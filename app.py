import os
from datetime import datetime, date
import json
import re
import secrets
from io import BytesIO
import zipfile
import xml.etree.ElementTree as ET
from flask import Flask, render_template, request, session, redirect, url_for, flash, abort, g, send_file
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-only-change-this")
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

engine = None
PENDING_IMPORTS = {}
if DATABASE_URL:
    # Neon supplies postgres:// or postgresql:// URLs. SQLAlchemy uses psycopg 3.
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
    elif DATABASE_URL.startswith("postgresql://"):
        DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
    engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_recycle=300)



def ensure_auth_tables(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS app_users (
            id BIGSERIAL PRIMARY KEY, username VARCHAR(80) NOT NULL UNIQUE,
            full_name VARCHAR(160) NOT NULL, password_hash TEXT NOT NULL,
            role VARCHAR(10) NOT NULL CHECK (role IN ('admin','qc','biller','supervisor')),
            is_active BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("""
        DO $migration$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname='app_users_role_check'
                  AND pg_get_constraintdef(oid) NOT LIKE '%supervisor%'
            ) THEN
                ALTER TABLE app_users DROP CONSTRAINT app_users_role_check;
            END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='app_users_role_check') THEN
                ALTER TABLE app_users ADD CONSTRAINT app_users_role_check
                CHECK (role IN ('admin','qc','biller','supervisor'));
            END IF;
        END $migration$;
    """))
    conn.execute(text("ALTER TABLE app_users ADD COLUMN IF NOT EXISTS biller_username VARCHAR(120)"))
    conn.execute(text("ALTER TABLE app_users ADD COLUMN IF NOT EXISTS assigned_site VARCHAR(20)"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS user_project_assignments (
            user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            PRIMARY KEY (user_id, project_id)
        )
    """))


def current_user():
    if not engine or not session.get("user_id"):
        return None
    with engine.begin() as conn:
        ensure_auth_tables(conn)
        return conn.execute(text("SELECT id,username,full_name,role,is_active,biller_username,assigned_site FROM app_users WHERE id=:id"),
                             {"id":session["user_id"]}).mappings().first()


def get_accessible_projects(user=None):
    user = user or getattr(g, "user", None)
    if not user:
        return []
    if user["role"] == "admin":
        return get_projects()
    with engine.begin() as conn:
        ensure_auth_tables(conn)
        return conn.execute(text("""
            SELECT p.id,p.name FROM projects p
            JOIN user_project_assignments a ON a.project_id=p.id
            WHERE a.user_id=:uid AND p.is_active=TRUE ORDER BY p.name
        """), {"uid":user["id"]}).mappings().all()


def project_is_accessible(project_id):
    return project_id is not None and any(int(p["id"]) == int(project_id) for p in get_accessible_projects())


def resolve_project_selection(projects, project_id):
    """Keep QC users inside their assignments and avoid an implicit All Projects view."""
    user = getattr(g, "user", None)
    if user and user["role"] in ("qc", "biller", "supervisor") and projects:
        assigned_ids = {int(project["id"]) for project in projects}
        if project_id is None:
            return int(projects[0]["id"])
        if int(project_id) not in assigned_ids:
            abort(403)
    return project_id


@app.before_request
def enforce_login():
    if request.endpoint in ("health","login","setup","logout","static") or not engine:
        return
    user = current_user()
    if not user or not user["is_active"]:
        session.clear()
        with engine.begin() as conn:
            ensure_auth_tables(conn)
            exists = conn.execute(text("SELECT EXISTS(SELECT 1 FROM app_users)")).scalar_one()
        return redirect(url_for("login" if exists else "setup", next=request.path))
    g.user = user
    if user["role"] == "biller" and request.endpoint not in ("dashboard", "my_error_records", "my_daily_accuracy", "my_notifications", "notification_detail", "announcement_attachment", "mark_notification_read"):
        return redirect(url_for("my_error_records"))
    if user["role"] == "supervisor" and request.endpoint not in ("dashboard", "running_accuracy", "accuracy_trends", "upload_speed", "supervisor_daily_accuracy", "announcements", "edit_announcement", "my_notifications", "notification_detail", "announcement_attachment", "mark_notification_read"):
        return redirect(url_for("dashboard"))


@app.get("/supervisor/upload-speed")
def upload_speed():
    if not getattr(g, "user", None) or g.user["role"] != "supervisor":
        abort(403)
    return render_template("upload_speed.html", db_status="Connected")


@app.context_processor
def account_context():
    return {"current_account":getattr(g,"user",None)}


def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not getattr(g,"user",None) or g.user["role"] != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped


@app.route("/setup", methods=["GET","POST"])
def setup():
    if not engine:
        return "Database is not configured",503
    with engine.begin() as conn:
        ensure_auth_tables(conn)
        exists=conn.execute(text("SELECT EXISTS(SELECT 1 FROM app_users)")).scalar_one()
    if exists:
        return redirect(url_for("login"))
    if request.method=="POST":
        username=(request.form.get("username") or "").strip().lower()
        full_name=(request.form.get("full_name") or "").strip()
        password=request.form.get("password") or ""
        confirm=request.form.get("confirm_password") or ""
        if not username or not full_name or len(password)<10 or password!=confirm:
            flash("Enter your name and username. Password must be at least 10 characters and match.","error")
        else:
            try:
                with engine.begin() as conn:
                    ensure_auth_tables(conn)
                    conn.execute(text("SELECT pg_advisory_xact_lock(82461729)"))
                    if not conn.execute(text("SELECT EXISTS(SELECT 1 FROM app_users)")).scalar_one():
                        conn.execute(text("INSERT INTO app_users(username,full_name,password_hash,role) VALUES (:u,:n,:p,'admin')"),
                                     {"u":username,"n":full_name,"p":generate_password_hash(password)})
                        flash("First Admin account created. Please log in.","success")
                return redirect(url_for("login"))
            except SQLAlchemyError:
                flash("Unable to create the first Admin account. Check the username and try again.","error")
    return render_template("setup.html",db_status="Connected")


@app.route("/login", methods=["GET","POST"])
def login():
    if not engine:
        return "Database is not configured",503
    with engine.begin() as conn:
        ensure_auth_tables(conn)
        exists=conn.execute(text("SELECT EXISTS(SELECT 1 FROM app_users)")).scalar_one()
    if not exists:
        return redirect(url_for("setup"))
    if request.method=="POST":
        username=(request.form.get("username") or "").strip().lower()
        password=request.form.get("password") or ""
        with engine.connect() as conn:
            user=conn.execute(text("SELECT id,password_hash,is_active FROM app_users WHERE username=:u"),
                              {"u":username}).mappings().first()
        if user and user["is_active"] and check_password_hash(user["password_hash"],password):
            session.clear()
            session["user_id"]=user["id"]
            return redirect(url_for("dashboard"))
        flash("Invalid username or password, or account is inactive.","error")
    return render_template("login.html",db_status="Connected")


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/accounts", methods=["GET","POST"])
@admin_required
def accounts():
    if request.method=="POST":
        username=(request.form.get("username") or "").strip().lower()
        full_name=(request.form.get("full_name") or "").strip()
        role=(request.form.get("role") or "qc").strip().lower()
        password=request.form.get("password") or ""
        project_ids=sorted({int(x) for x in request.form.getlist("project_ids") if x.isdigit()})
        biller_username=(request.form.get("biller_username") or "").strip()
        assigned_site=(request.form.get("assigned_site") or "").strip()
        if assigned_site not in ("", "Leyte", "Manila"):
            assigned_site=""
        if not username or not full_name or role not in ("admin","qc","biller","supervisor") or len(password)<10:
            flash("Complete the account details. Password must be at least 10 characters.","error")
        elif role=="admin" and project_ids:
            flash("Admin accounts automatically access all active projects.","error")
        else:
            try:
                with engine.begin() as conn:
                    ensure_auth_tables(conn)
                    valid=conn.execute(text("SELECT id FROM projects WHERE is_active=TRUE AND id=ANY(:ids)"),
                                       {"ids":project_ids}).scalars().all() if project_ids else []
                    if len(valid)!=len(project_ids):
                        raise ValueError("One or more selected projects are invalid.")
                    if role == "supervisor" and len(project_ids) != 1:
                        raise ValueError("Supervisor accounts require exactly one project assignment.")
                    if role == "biller" and (not biller_username or not project_ids or not assigned_site):
                        raise ValueError("Biller accounts require the exact ERROR workbook USERNAME, at least one project, and a site.")
                    if role != "biller":
                        biller_username, assigned_site = None, None
                    uid=conn.execute(text("""INSERT INTO app_users
                        (username,full_name,password_hash,role,biller_username,assigned_site)
                        VALUES (:u,:n,:p,:r,:bu,:site) RETURNING id"""),
                        {"u":username,"n":full_name,"p":generate_password_hash(password),"r":role,
                         "bu":biller_username,"site":assigned_site}).scalar_one()
                    if role in ("qc","biller","supervisor"):
                        for pid in project_ids:
                            conn.execute(text("INSERT INTO user_project_assignments(user_id,project_id) VALUES (:u,:p)"),{"u":uid,"p":pid})
                flash("Account created.","success")
            except ValueError as exc:
                flash(str(exc),"error")
            except SQLAlchemyError:
                flash("Could not create account. Username must be unique.","error")
    with engine.begin() as conn:
        ensure_auth_tables(conn)
        users=conn.execute(text("""
            SELECT u.id,u.username,u.full_name,u.role,u.is_active,u.biller_username,u.assigned_site,
              COALESCE(array_agg(p.id) FILTER (WHERE p.id IS NOT NULL),ARRAY[]::BIGINT[]) AS project_ids
            FROM app_users u LEFT JOIN user_project_assignments a ON a.user_id=u.id
            LEFT JOIN projects p ON p.id=a.project_id GROUP BY u.id ORDER BY u.created_at
        """)).mappings().all()
    return render_template("accounts.html",users=users,projects=get_projects(),db_status="Connected")


@app.post("/accounts/<int:user_id>/update")
@admin_required
def update_account(user_id):
    full_name=(request.form.get("full_name") or "").strip()
    role=(request.form.get("role") or "qc").strip().lower()
    password=request.form.get("password") or ""
    project_ids=sorted({int(x) for x in request.form.getlist("project_ids") if x.isdigit()})
    biller_username=(request.form.get("biller_username") or "").strip()
    assigned_site=(request.form.get("assigned_site") or "").strip()
    if assigned_site not in ("", "Leyte", "Manila"):
        assigned_site=""
    if not full_name or role not in ("admin","qc","biller","supervisor") or (password and len(password)<10) or (role=="admin" and project_ids) or (role=="biller" and (not biller_username or not project_ids or not assigned_site)) or (role=="supervisor" and len(project_ids)!=1):
        flash("Invalid account details or assignments.","error")
        return redirect(url_for("accounts"))
    try:
        with engine.begin() as conn:
            ensure_auth_tables(conn)
            target=conn.execute(text("SELECT id,role,is_active FROM app_users WHERE id=:id FOR UPDATE"),{"id":user_id}).mappings().first()
            if not target:
                abort(404)
            if target["role"]=="admin" and role!="admin" and target["is_active"]:
                count=conn.execute(text("SELECT COUNT(*) FROM app_users WHERE role='admin' AND is_active=TRUE")).scalar_one()
                if count<=1:
                    raise ValueError("Cannot change the last active Admin account.")
            valid=conn.execute(text("SELECT id FROM projects WHERE is_active=TRUE AND id=ANY(:ids)"),{"ids":project_ids}).scalars().all() if project_ids else []
            if len(valid)!=len(project_ids):
                raise ValueError("One or more selected projects are invalid.")
            conn.execute(text("""
                UPDATE app_users SET full_name=:n,role=:r,biller_username=:bu,assigned_site=:site,
                password_hash=CASE WHEN :has_password THEN :hash ELSE password_hash END,
                updated_at=NOW() WHERE id=:id
            """),{"n":full_name,"r":role,"bu":biller_username if role=="biller" else None,
                  "site":assigned_site if role=="biller" else None,"has_password":bool(password),
                  "hash":generate_password_hash(password) if password else None,"id":user_id})
            conn.execute(text("DELETE FROM user_project_assignments WHERE user_id=:id"),{"id":user_id})
            if role in ("qc","biller","supervisor"):
                for pid in project_ids:
                    conn.execute(text("INSERT INTO user_project_assignments(user_id,project_id) VALUES (:u,:p)"),{"u":user_id,"p":pid})
        flash("Account updated. Blank password keeps the current password.","success")
    except ValueError as exc:
        flash(str(exc),"error")
    except SQLAlchemyError:
        flash("Unable to update this account.","error")
    return redirect(url_for("accounts"))


@app.post("/accounts/<int:user_id>/deactivate")
@admin_required
def deactivate_account(user_id):
    if user_id==g.user["id"]:
        flash("You cannot deactivate your own account.","error")
        return redirect(url_for("accounts"))
    with engine.begin() as conn:
        ensure_auth_tables(conn)
        target=conn.execute(text("SELECT role,is_active FROM app_users WHERE id=:id FOR UPDATE"),{"id":user_id}).mappings().first()
        if not target:
            abort(404)
        if target["role"]=="admin" and target["is_active"]:
            count=conn.execute(text("SELECT COUNT(*) FROM app_users WHERE role='admin' AND is_active=TRUE")).scalar_one()
            if count<=1:
                flash("Cannot deactivate the last active Admin account.","error")
                return redirect(url_for("accounts"))
        conn.execute(text("UPDATE app_users SET is_active=FALSE,updated_at=NOW() WHERE id=:id"),{"id":user_id})
    flash("Account deactivated. Existing imported records are preserved.","success")
    return redirect(url_for("accounts"))

@app.post("/accounts/<int:user_id>/delete")
@admin_required
def delete_account(user_id):
    if user_id==g.user["id"]:
        flash("You cannot delete your own account.","error")
        return redirect(url_for("accounts"))
    with engine.begin() as conn:
        ensure_auth_tables(conn)
        target=conn.execute(text("SELECT role,is_active FROM app_users WHERE id=:id FOR UPDATE"),{"id":user_id}).mappings().first()
        if not target:
            abort(404)
        if target["role"]=="admin" and target["is_active"]:
            count=conn.execute(text("SELECT COUNT(*) FROM app_users WHERE role='admin' AND is_active=TRUE")).scalar_one()
            if count<=1:
                flash("Cannot delete the last active Admin account.","error")
                return redirect(url_for("accounts"))
        conn.execute(text("DELETE FROM app_users WHERE id=:id"),{"id":user_id})
    flash("Account deleted. Existing imported records are preserved.","success")
    return redirect(url_for("accounts"))



def staff_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not getattr(g, "user", None) or g.user["role"] not in ("admin", "qc", "supervisor"):
            abort(403)
        return fn(*args, **kwargs)
    return wrapped


def ensure_error_tables(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS error_records (
          id BIGSERIAL PRIMARY KEY, record_key VARCHAR(64) UNIQUE NOT NULL,
          billed_date DATE, source VARCHAR(120), audit_type VARCHAR(120),
          biller_name VARCHAR(160), username VARCHAR(120) NOT NULL,
          id_number VARCHAR(80), auditor VARCHAR(160), pro VARCHAR(120) NOT NULL,
          zb_field VARCHAR(160), error_details TEXT,
          project_id BIGINT NOT NULL REFERENCES projects(id), site VARCHAR(20) NOT NULL,
          verified_error VARCHAR(12) NOT NULL DEFAULT '', qc_explanation TEXT,
          qc_name VARCHAR(160), imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS biller_error_responses (
          id BIGSERIAL PRIMARY KEY, error_record_id BIGINT NOT NULL REFERENCES error_records(id) ON DELETE CASCADE,
          biller_username VARCHAR(120) NOT NULL, biller_comment TEXT NOT NULL,
          submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(error_record_id)
        )
    """))
    conn.execute(text("ALTER TABLE error_records ADD COLUMN IF NOT EXISTS biller_verified_error VARCHAR(12) NOT NULL DEFAULT 'PENDING'"))


@app.route("/error-records/upload", methods=["GET", "POST"])
@staff_required
def error_records_upload():
    # Admin can upload to any active project; QC is restricted to assigned projects.
    projects = get_accessible_projects()
    if request.method == "POST":
        project_id = request.form.get("project_id", type=int)
        site = (request.form.get("site") or "").strip()
        upload = request.files.get("file")
        if not any(int(p["id"]) == project_id for p in projects) or site not in ("Leyte", "Manila") or not upload or not upload.filename:
            flash("Select a project, site, and ERROR workbook.", "error")
            return redirect(url_for("error_records_upload"))
        try:
            filename = (upload.filename or "").lower()
            raw = upload.read()
            if filename.endswith(".xlsx"):
                from openpyxl import load_workbook
                wb = load_workbook(BytesIO(raw), read_only=True, data_only=True)
                sheets = [(ws.title, list(ws.iter_rows(values_only=True))) for ws in wb.worksheets]
                wb.close()
            elif filename.endswith(".ods"):
                sheets = read_ods_stream(raw)
            else:
                raise ValueError("Only .xlsx and .ods ERROR workbooks are supported.")
            selected = None
            for sheet_name, sheet_rows in sheets:
                for row_index, row in enumerate(sheet_rows[:30]):
                    headers = [normalized_header(v) for v in (row or [])]
                    has_user = any(v in headers for v in ("username", "user"))
                    has_pro = any(v in headers for v in ("pro", "pronumber"))
                    if has_user and has_pro:
                        selected = (headers, sheet_rows[row_index + 1:])
                        break
                if selected:
                    break
            if not selected:
                raise ValueError("ERROR workbook must contain USERNAME and PRO/PRO NUMBER columns.")
            headers, data_rows = selected
            positions = {h:i for i,h in enumerate(headers) if h}
            aliases = {"username":("username","user"),"pro":("pro","pronumber"),"billed_date":("billeddate","date"),"source":("source","origin"),"audit_type":("audittype","type"),"biller_name":("billername","biller","name"),"id_number":("idnumber","id","employeeid"),"auditor":("auditor","auditby"),"zb_field":("zbfield","field"),"error_details":("errordetails","error","details"),"project":("project","projectname"),"site":("site","location")}
            indices = {k:next((positions[a] for a in names if a in positions),None) for k,names in aliases.items()}
            def cell(row, key):
                i = indices[key]
                return row[i] if i is not None and i < len(row) else None
            rows = []
            for row in data_rows:
                if not row or all(v is None or str(v).strip()=="" for v in row):
                    continue
                username, pro = str(cell(row,"username") or "").strip(), str(cell(row,"pro") or "").strip()
                if not username or not pro:
                    continue
                billed = cell(row,"billed_date")
                if isinstance(billed, datetime): billed = billed.date()
                elif billed is not None and str(billed).strip(): billed = date.fromisoformat(parse_work_date(billed))
                else: billed = None
                def clean(v): return str(v).strip() if v is not None else None
                rows.append({"username":username,"pro":pro,"billed_date":billed,"source":clean(cell(row,"source")),"audit_type":clean(cell(row,"audit_type")),"biller_name":clean(cell(row,"biller_name")),"id_number":clean(cell(row,"id_number")),"auditor":clean(cell(row,"auditor")),"zb_field":clean(cell(row,"zb_field")),"error_details":clean(cell(row,"error_details")),"project":clean(cell(row,"project")),"site":clean(cell(row,"site"))})
            if not rows: raise ValueError("No valid rows found. Each record needs USERNAME and PRO.")
            if len(rows) > 10000: raise ValueError("Maximum 10,000 ERROR rows per upload.")
            with engine.begin() as conn:
                ensure_error_tables(conn)
                project_lookup={str(p["name"]).strip().casefold():int(p["id"]) for p in projects}
                for row in rows:
                    row_project_id=project_lookup.get((row.get("project") or "").strip().casefold(),project_id)
                    if row.get("project") and row["project"].strip().casefold() not in project_lookup:
                        raise ValueError("Workbook contains an unknown PROJECT: "+row["project"])
                    row_site=(row.get("site") or site).strip()
                    if row_site.casefold() not in ("leyte","manila"):
                        raise ValueError("Workbook SITE must be Leyte or Manila.")
                    row_site="Leyte" if row_site.casefold()=="leyte" else "Manila"
                    key_data = [str(row.get(k) or "") for k in ("billed_date","source","audit_type","biller_name","username","id_number","auditor","pro","zb_field","error_details")]
                    record_key = __import__("hashlib").sha256("\x1f".join(key_data + [str(row_project_id),row_site]).encode()).hexdigest()
                    conn.execute(text("""INSERT INTO error_records(record_key,billed_date,source,audit_type,biller_name,username,id_number,auditor,pro,zb_field,error_details,project_id,site)
                      VALUES(:key,:billed,:source,:audit,:biller,:username,:id,:auditor,:pro,:field,:details,:project,:site)
                      ON CONFLICT(record_key) DO UPDATE SET billed_date=EXCLUDED.billed_date,source=EXCLUDED.source,audit_type=EXCLUDED.audit_type,biller_name=EXCLUDED.biller_name,id_number=EXCLUDED.id_number,auditor=EXCLUDED.auditor,zb_field=EXCLUDED.zb_field,error_details=EXCLUDED.error_details,updated_at=NOW()"""),
                      {"key":record_key,"billed":row["billed_date"],"source":row["source"],"audit":row["audit_type"],"biller":row["biller_name"],"username":row["username"],"id":row["id_number"],"auditor":row["auditor"],"pro":row["pro"],"field":row["zb_field"],"details":row["error_details"],"project":row_project_id,"site":row_site})
            flash(f"Imported or updated {len(rows)} new-system ERROR records. Existing comments and QC fields were preserved.","success")
        except Exception as exc:
            flash(f"Import failed: {exc}","error")
        return redirect(url_for("error_records_upload"))
    return render_template("error_records_upload.html", projects=projects, db_status="Connected")

@app.get("/error-records")
@staff_required
def error_records_review():
    selected_date = (request.args.get("date") or "").strip()
    try:
        selected_date = date.fromisoformat(selected_date).isoformat() if selected_date else ""
    except ValueError:
        selected_date = ""

    projects = get_accessible_projects()
    allowed_project_ids = {int(p["id"]) for p in projects}
    selected_project = request.args.get("project", type=int)
    if selected_project not in allowed_project_ids:
        selected_project = None
    selected_site = (request.args.get("site") or "").strip()
    if selected_site not in ("Leyte", "Manila"):
        selected_site = ""

    params = {"selected_project": selected_project, "selected_site": selected_site,
              "selected_date": selected_date or ""}
    if g.user["role"] == "admin":
        scope_join = "JOIN biller_error_responses r ON r.error_record_id=e.id"
        scope_where = "BTRIM(COALESCE(r.biller_comment,'')) <> ''"
    else:
        scope_join = "JOIN user_project_assignments a ON a.project_id=e.project_id AND a.user_id=:uid LEFT JOIN biller_error_responses r ON r.error_record_id=e.id"
        scope_where = "e.biller_verified_error='N'"
        params["uid"] = g.user["id"]

    filter_sql = """
      AND (CAST(:selected_project AS INTEGER) IS NULL OR e.project_id=CAST(:selected_project AS INTEGER))
      AND (CAST(:selected_site AS TEXT) = '' OR e.site=CAST(:selected_site AS TEXT))
    """
    with engine.begin() as conn:
        ensure_error_tables(conn)
        site_rows = conn.execute(text(f"""
          SELECT DISTINCT e.site FROM error_records e
          {scope_join}
          WHERE {scope_where} {filter_sql}
          ORDER BY e.site
        """), params).scalars().all()
        date_rows = conn.execute(text(f"""
          SELECT DISTINCT e.billed_date FROM error_records e
          {scope_join}
          WHERE {scope_where} {filter_sql}
            AND e.billed_date IS NOT NULL
          ORDER BY e.billed_date DESC
        """), params).scalars().all()
        query = f"""
          SELECT e.*,p.name AS project_name,r.biller_comment
          FROM error_records e JOIN projects p ON p.id=e.project_id
          {scope_join}
          WHERE {scope_where} {filter_sql}
            AND (CAST(:selected_date AS TEXT) = '' OR e.billed_date = CAST(:selected_date AS DATE))
          ORDER BY e.billed_date DESC NULLS LAST,e.id DESC LIMIT 500
        """
        records = conn.execute(text(query), params).mappings().all()
    return render_template("error_records_review.html", records=records,
      projects=projects, site_options=site_rows, date_options=date_rows,
      selected_project=selected_project, selected_site=selected_site,
      selected_date=selected_date, db_status="Connected")

@app.post("/error-records/<int:record_id>/qc")
@staff_required
def update_error_qc(record_id):
    verified=(request.form.get("verified_error") or "").strip().upper()
    explanation=(request.form.get("qc_explanation") or "").strip()
    if verified not in ("","Y","N","PENDING"):
        flash("VERIFIED ERROR must be Y, N, or PENDING.","error")
        return redirect(url_for("error_records_review"))
    with engine.begin() as conn:
        ensure_error_tables(conn)
        result=conn.execute(text("""UPDATE error_records SET verified_error=:v,qc_explanation=:q,qc_name=:n,updated_at=NOW()
          WHERE id=:id AND (:admin OR project_id IN (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
          {"v":verified,"q":explanation,"n":g.user["full_name"],"id":record_id,"admin":g.user["role"]=="admin","uid":g.user["id"]})
        if result.rowcount == 0:
            abort(404)
    flash("QC review saved.","success")
    return redirect(url_for("error_records_review"))

@app.route("/my-error-records", methods=["GET","POST"])
def my_error_records():
    user=g.user
    if not user or user["role"]!="biller": abort(403)
    selected_date=(request.args.get("date") or "").strip()
    try:
        selected_date=date.fromisoformat(selected_date).isoformat() if selected_date else ""
    except ValueError:
        selected_date=""
    with engine.begin() as conn:
        ensure_error_tables(conn)
        if request.method=="POST":
            rid=request.form.get("record_id",type=int)
            comment=(request.form.get("biller_comment") or "").strip()
            biller_verified=(request.form.get("biller_verified_error") or "PENDING").strip().upper()
            allowed=conn.execute(text("SELECT e.id FROM error_records e JOIN user_project_assignments a ON a.project_id=e.project_id AND a.user_id=:uid WHERE e.id=:id AND lower(e.username)=lower(:username) AND e.site=:site"),{"uid":user["id"],"id":rid,"username":user["biller_username"],"site":user["assigned_site"]}).scalar_one_or_none() if rid else None
            if biller_verified not in ("Y","N","PENDING"):
                flash("Biller Verified Error must be Y, N, or PENDING.","error")
            elif not comment or allowed is None:
                flash("Record not found in your assigned project/site, or comment is blank.","error")
            else:
                conn.execute(text("INSERT INTO biller_error_responses(error_record_id,biller_username,biller_comment) VALUES(:id,:u,:c) ON CONFLICT(error_record_id) DO UPDATE SET biller_comment=EXCLUDED.biller_comment,submitted_at=NOW()"),{"id":rid,"u":user["biller_username"],"c":comment})
                conn.execute(text("UPDATE error_records SET biller_verified_error=:v,updated_at=NOW() WHERE id=:id"),{"v":biller_verified,"id":rid})
                flash("Your response has been submitted.","success")
        base_params={"uid":user["id"],"username":user["biller_username"],"site":user["assigned_site"]}
        date_options=conn.execute(text("""SELECT DISTINCT e.billed_date FROM error_records e
          JOIN user_project_assignments a ON a.project_id=e.project_id AND a.user_id=:uid
          WHERE lower(e.username)=lower(:username) AND e.site=:site AND e.billed_date IS NOT NULL
          ORDER BY e.billed_date DESC"""),base_params).scalars().all()
        query_params={**base_params,"selected_date":selected_date or ""}
        records=conn.execute(text("""SELECT e.*,p.name AS project_name,r.biller_comment FROM error_records e
          JOIN projects p ON p.id=e.project_id JOIN user_project_assignments a ON a.project_id=e.project_id AND a.user_id=:uid
          LEFT JOIN biller_error_responses r ON r.error_record_id=e.id
          WHERE lower(e.username)=lower(:username) AND e.site=:site
            AND (CAST(:selected_date AS TEXT) = '' OR e.billed_date = CAST(:selected_date AS DATE))
          ORDER BY e.billed_date DESC NULLS LAST,e.id DESC LIMIT 1000"""),query_params).mappings().all()
    return render_template("my_error_records.html",records=records,date_options=date_options,selected_date=selected_date,db_status="Connected")



@app.route("/projects", methods=["GET", "POST"])
@admin_required
def projects():
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        if not name or len(name) > 100:
            flash("Enter a project name with a maximum of 100 characters.", "error")
        else:
            try:
                with engine.begin() as conn:
                    existing = conn.execute(text("SELECT id FROM projects WHERE lower(name)=lower(:name)"), {"name": name}).first()
                    if existing:
                        flash("A project with that name already exists.", "error")
                    else:
                        conn.execute(text("INSERT INTO projects(name) VALUES (:name)"), {"name": name})
                        flash("Project added successfully. It is now available in project filters and upload forms.", "success")
            except SQLAlchemyError:
                flash("Unable to add the project. Please try again.", "error")
        return redirect(url_for("projects"))
    with engine.connect() as conn:
        project_rows = conn.execute(text("SELECT id, name, is_active, created_at FROM projects ORDER BY name")).mappings().all()
    return render_template("projects.html", projects=project_rows, db_status="Connected")


def get_projects():
    if not engine:
        return []
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT id, name FROM projects WHERE is_active = TRUE ORDER BY name")
        ).mappings().all()


def get_monthly_rows(project_id, year, site=None):
    # External owns volume/error metrics and both WC/WOC accuracy values.
    # Internal owns only Internal Accuracy. Legacy monthly rows remain fallback.
    if not engine or project_id is None:
        return []
    query = """
        WITH daily_biller_totals AS (
            SELECT project_id, source_type, work_date,
                   SUM(billed_processed) AS billed_processed,
                   SUM(audited) AS audited,
                   SUM(error_count) AS error_count,
                   SUM(accuracy_pct * audited) AS accuracy_weighted_sum,
                   SUM(CASE WHEN accuracy_pct IS NOT NULL THEN audited ELSE 0 END) AS accuracy_weight,
                   SUM(COALESCE(
                       accuracy_woc_pct,
                       CASE
                           WHEN source_type = 'EXTERNAL'
                                AND source_details ? 'PER AUDITED ACCURACY - WOC'
                                AND (source_details ->> 'PER AUDITED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                               THEN (source_details ->> 'PER AUDITED ACCURACY - WOC')::NUMERIC
                           ELSE NULL
                       END
                   ) * audited) AS accuracy_woc_weighted_sum,
                   SUM(CASE WHEN COALESCE(
                       accuracy_woc_pct,
                       CASE
                           WHEN source_type = 'EXTERNAL'
                                AND source_details ? 'PER AUDITED ACCURACY - WOC'
                                AND (source_details ->> 'PER AUDITED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                               THEN (source_details ->> 'PER AUDITED ACCURACY - WOC')::NUMERIC
                           ELSE NULL
                       END
                   ) IS NOT NULL THEN audited ELSE 0 END) AS accuracy_woc_weight
            FROM daily_biller_accuracy
            WHERE project_id = :project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date) = :year
            GROUP BY project_id, source_type, work_date
            UNION ALL
            SELECT project_id, source_type, work_date,
                   SUM(billed_processed), SUM(audited), SUM(error_count),
                   SUM(accuracy_pct * audited),
                   SUM(CASE WHEN accuracy_pct IS NOT NULL THEN audited ELSE 0 END),
                   SUM(accuracy_woc_pct * audited),
                   SUM(CASE WHEN accuracy_woc_pct IS NOT NULL THEN audited ELSE 0 END)
            FROM daily_project_accuracy
            WHERE project_id = :project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date) = :year
            GROUP BY project_id, source_type, work_date
        ),
        daily_source_totals AS (
            SELECT project_id, source_type, work_date,
                   billed_processed, audited, error_count,
                   accuracy_weighted_sum, accuracy_weight,
                   accuracy_woc_weighted_sum, accuracy_woc_weight
            FROM daily_biller_totals
            UNION ALL
            SELECT d.project_id, d.source_type, d.work_date,
                   d.billed_processed, d.audited, d.error_count,
                   NULL::NUMERIC AS accuracy_weighted_sum,
                   NULL::NUMERIC AS accuracy_weight,
                   NULL::NUMERIC AS accuracy_woc_weighted_sum,
                   NULL::NUMERIC AS accuracy_woc_weight
            FROM daily_accuracy d
            WHERE d.project_id = :project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM d.work_date) = :year
              AND NOT EXISTS (
                  SELECT 1 FROM daily_biller_totals b
                  WHERE b.project_id = d.project_id
                    AND b.source_type = d.source_type
                    AND b.work_date = d.work_date
              )
        ),
        month_keys AS (
            SELECT report_month
            FROM monthly_metrics
            WHERE report_year = :year AND project_id = :project_id AND CAST(:site AS VARCHAR) IS NULL
            UNION
            SELECT EXTRACT(MONTH FROM work_date)::INTEGER
            FROM daily_source_totals
        )
        SELECT k.report_month,
               CASE WHEN EXISTS (
                   SELECT 1 FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ) THEN (
                   SELECT SUM(d.billed_processed) FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ) ELSE m.billed_processed END AS billed_processed,
               CASE WHEN EXISTS (
                   SELECT 1 FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ) THEN (
                   SELECT SUM(d.audited) FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ) ELSE m.audited END AS audited,
               CASE WHEN EXISTS (
                   SELECT 1 FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ) THEN (
                   SELECT SUM(d.error_count) FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ) ELSE m.error_count END AS error_count,
               COALESCE((
                   SELECT SUM(dp.disputes)
                   FROM daily_project_accuracy dp
                   WHERE dp.project_id = :project_id
                     AND (CAST(:site AS VARCHAR) IS NULL OR dp.site = CAST(:site AS VARCHAR))
                     AND dp.source_type = 'EXTERNAL'
                     AND EXTRACT(YEAR FROM dp.work_date) = :year
                     AND EXTRACT(MONTH FROM dp.work_date) = k.report_month
               ), 0) + COALESCE((
                   SELECT SUM(
                       CASE
                           WHEN jsonb_typeof(kv.value) = 'number'
                               THEN (kv.value #>> '{}')::NUMERIC
                           WHEN jsonb_typeof(kv.value) = 'string'
                                AND btrim(kv.value #>> '{}') ~ '^[0-9]+([.][0-9]+)?$'
                               THEN btrim(kv.value #>> '{}')::NUMERIC
                           ELSE NULL
                       END
                   )
                   FROM daily_biller_accuracy db
                   CROSS JOIN LATERAL jsonb_each(db.source_details) AS kv(key, value)
                   WHERE db.project_id = :project_id
                     AND (CAST(:site AS VARCHAR) IS NULL OR db.site = CAST(:site AS VARCHAR))
                     AND db.source_type = 'EXTERNAL'
                     AND EXTRACT(YEAR FROM db.work_date) = :year
                     AND EXTRACT(MONTH FROM db.work_date) = k.report_month
                     AND regexp_replace(lower(kv.key), '[^a-z0-9]', '', 'g') = 'disputewoc'
               ), 0) AS disputes,
               COALESCE((
                   SELECT CASE WHEN SUM(d.accuracy_weight) = 0 THEN NULL
                               ELSE SUM(d.accuracy_weighted_sum) / SUM(d.accuracy_weight) END
                   FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ), m.external_accuracy) AS external_accuracy_wc,
               (
                   SELECT CASE WHEN SUM(d.accuracy_woc_weight) = 0 THEN NULL
                               ELSE SUM(d.accuracy_woc_weighted_sum) / SUM(d.accuracy_woc_weight) END
                   FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ) AS external_accuracy_woc,
               (
                   SELECT SUM(p.projected_value * p.audited) /
                          NULLIF(SUM(p.audited) FILTER (WHERE p.projected_value IS NOT NULL), 0)
                   FROM (
                       SELECT d.audited,
                              CASE WHEN (d.source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                                   THEN (d.source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC
                                   ELSE NULL END AS projected_value
                       FROM daily_biller_accuracy d
                       WHERE d.project_id = :project_id
                         AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                         AND d.source_type = 'EXTERNAL'
                         AND EXTRACT(YEAR FROM d.work_date) = :year
                         AND EXTRACT(MONTH FROM d.work_date) = k.report_month
                       UNION ALL
                       SELECT d.audited,
                              CASE WHEN (d.source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                                   THEN (d.source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC
                                   ELSE NULL END AS projected_value
                       FROM daily_project_accuracy d
                       WHERE d.project_id = :project_id
                         AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                         AND d.source_type = 'EXTERNAL'
                         AND EXTRACT(YEAR FROM d.work_date) = :year
                         AND EXTRACT(MONTH FROM d.work_date) = k.report_month
                   ) p
               ) AS external_projected_woc,
               COALESCE((
                   SELECT CASE WHEN SUM(d.accuracy_weight) = 0 THEN NULL
                               ELSE SUM(d.accuracy_weighted_sum) / SUM(d.accuracy_weight) END
                   FROM daily_source_totals d
                   WHERE d.source_type = 'INTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ), m.internal_accuracy) AS internal_accuracy
        FROM month_keys k
        LEFT JOIN monthly_metrics m
          ON m.project_id = :project_id
         AND m.report_year = :year
         AND m.report_month = k.report_month
         AND CAST(:site AS VARCHAR) IS NULL
        ORDER BY k.report_month
    """
    with engine.begin() as conn:
        ensure_daily_table(conn)
        return conn.execute(
            text(query), {"year": year, "project_id": project_id, "site": site}
        ).mappings().all()



@app.get("/my-daily-accuracy")
def my_daily_accuracy():
    if g.user["role"] != "biller":
        abort(403)

    selected_month = (request.args.get("month") or date.today().strftime("%Y-%m")).strip()
    try:
        month_start = date.fromisoformat(selected_month + "-01")
    except ValueError:
        month_start = date.today().replace(day=1)
        selected_month = month_start.strftime("%Y-%m")
    if month_start.month == 12:
        month_end = date(month_start.year + 1, 1, 1)
    else:
        month_end = date(month_start.year, month_start.month + 1, 1)

    assigned_projects = get_accessible_projects(g.user)
    project_views = []
    db_status = "Connected" if engine else "Not configured"

    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                for project in assigned_projects:
                    records = {}
                    own_rows = conn.execute(text("""
                        SELECT work_date, source_type, accuracy_pct, accuracy_woc_pct
                        FROM daily_biller_accuracy
                        WHERE project_id=:project_id
                          AND site=:site
                          AND lower(btrim(biller_name))=lower(btrim(:biller_username))
                          AND work_date >= :month_start AND work_date < :month_end
                        ORDER BY work_date
                    """), {
                        "project_id": project["id"],
                        "site": g.user["assigned_site"],
                        "biller_username": g.user["biller_username"],
                        "month_start": month_start,
                        "month_end": month_end,
                    }).mappings().all()

                    for source in own_rows:
                        day = source["work_date"]
                        item = records.setdefault(day, {
                            "date": day, "internal": None, "external_wc": None, "external_woc": None
                        })
                        if source["source_type"] == "INTERNAL":
                            item["internal"] = float(source["accuracy_pct"]) if source["accuracy_pct"] is not None else None
                        elif source["source_type"] == "EXTERNAL":
                            item["external_wc"] = float(source["accuracy_pct"]) if source["accuracy_pct"] is not None else None
                            item["external_woc"] = float(source["accuracy_woc_pct"]) if source["accuracy_woc_pct"] is not None else None

                    # ACT external accuracy is imported project-wide, not per biller.
                    if str(project["name"]).strip().upper() == "ACT":
                        project_rows = conn.execute(text("""
                            SELECT work_date, accuracy_pct, accuracy_woc_pct
                            FROM daily_project_accuracy
                            WHERE project_id=:project_id AND site=:site
                              AND source_type='EXTERNAL'
                              AND work_date >= :month_start AND work_date < :month_end
                            ORDER BY work_date
                        """), {
                            "project_id": project["id"], "site": g.user["assigned_site"],
                            "month_start": month_start, "month_end": month_end,
                        }).mappings().all()
                        for source in project_rows:
                            item = records.setdefault(source["work_date"], {
                                "date": source["work_date"], "internal": None,
                                "external_wc": None, "external_woc": None
                            })
                            if item["external_wc"] is None and source["accuracy_pct"] is not None:
                                item["external_wc"] = float(source["accuracy_pct"])
                            if item["external_woc"] is None and source["accuracy_woc_pct"] is not None:
                                item["external_woc"] = float(source["accuracy_woc_pct"])

                    daily_rows = sorted(records.values(), key=lambda row: row["date"])
                    for row in daily_rows:
                        row["internal_below"] = row["internal"] is not None and row["internal"] < 97
                        row["external_wc_below"] = row["external_wc"] is not None and row["external_wc"] < 95
                        row["external_woc_below"] = row["external_woc"] is not None and row["external_woc"] < 95
                        row["below"] = row["internal_below"] or row["external_wc_below"] or row["external_woc_below"]

                    latest = {}
                    for key in ("internal", "external_wc", "external_woc"):
                        values = [row[key] for row in daily_rows if row[key] is not None]
                        latest[key] = values[-1] if values else None

                    series_defs = [
                        ("Internal Accuracy", "internal", "#2f9b72"),
                        ("External Accuracy · WC", "external_wc", "#4568e8"),
                        ("External Accuracy · WOC", "external_woc", "#8064d9"),
                    ]
                    chart_series = []
                    if daily_rows:
                        width = 780 / max(1, len(daily_rows) - 1)
                        for label, key, color in series_defs:
                            points = []
                            point_details = []
                            for idx, row in enumerate(daily_rows):
                                value = row[key]
                                if value is not None:
                                    x = 60 + idx * width
                                    y = 250 - ((max(50, min(100, value)) - 50) * 4)
                                    points.append(f"{x:.1f},{y:.1f}")
                                    point_details.append({
                                        "x": f"{x:.1f}", "y": f"{y:.1f}",
                                        "value": f"{value:.2f}", "date_label": row["date"].strftime("%d")
                                    })
                            if points:
                                chart_series.append({
                                    "label": label, "key": key, "color": color,
                                    "points": " ".join(points), "point_details": point_details
                                })

                    project_views.append({
                        "name": project["name"], "rows": daily_rows, "latest": latest,
                        "chart_series": chart_series, "has_data": bool(daily_rows),
                    })
        except SQLAlchemyError:
            db_status = "Connection error"

    return render_template(
        "biller_daily_accuracy.html",
        month=selected_month,
        project_views=project_views,
        assigned_projects=assigned_projects,
        site=g.user["assigned_site"],
        db_status=db_status,
    )




@app.get("/supervisor/daily-accuracy")
def supervisor_daily_accuracy():
    if g.user["role"] != "supervisor": abort(403)
    selected_month=(request.args.get("month") or date.today().strftime("%Y-%m")).strip()
    try: month_start=date.fromisoformat(selected_month+"-01")
    except ValueError:
        month_start=date.today().replace(day=1); selected_month=month_start.strftime("%Y-%m")
    month_end=date(month_start.year+(1 if month_start.month==12 else 0),1 if month_start.month==12 else month_start.month+1,1)
    assigned_projects=get_accessible_projects(g.user); project_views=[]; db_status="Connected" if engine else "Not configured"
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                for project in assigned_projects:
                    table="daily_project_accuracy" if str(project["name"]).strip().upper()=="ACT" else "daily_biller_accuracy"
                    site_filter=" AND source_type IN ('INTERNAL','EXTERNAL')" if table=="daily_project_accuracy" else ""
                    rows=conn.execute(text(f"""
                      SELECT work_date,
                        SUM(accuracy_pct*audited) FILTER (WHERE source_type='INTERNAL' AND accuracy_pct IS NOT NULL)/NULLIF(SUM(audited) FILTER (WHERE source_type='INTERNAL' AND accuracy_pct IS NOT NULL),0) internal,
                        SUM(accuracy_pct*audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_pct IS NOT NULL)/NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_pct IS NOT NULL),0) external_wc,
                        SUM(accuracy_woc_pct*audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL)/NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL),0) external_woc,
                        SUM(CASE WHEN source_type='EXTERNAL' AND (source_details->>'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?
    if g.user["role"] == "biller":
        year = request.args.get("year", datetime.now().year, type=int)
        assigned_projects = get_accessible_projects(g.user)
        project_dashboards = []
        month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        totals = {"billed": 0.0, "audited": 0.0, "errors": 0.0, "disputes": 0.0}
        if engine:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                for project in assigned_projects:
                    rows = conn.execute(text("""
                        SELECT EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                          SUM(billed_processed) FILTER (WHERE source_type='EXTERNAL') AS external_billed,
                          SUM(billed_processed) FILTER (WHERE source_type='INTERNAL') AS internal_billed,
                          SUM(audited) FILTER (WHERE source_type='EXTERNAL') AS audited,
                          SUM(error_count) FILTER (WHERE source_type='EXTERNAL') AS errors,
                          SUM(accuracy_pct * audited) FILTER (WHERE source_type='INTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='INTERNAL' AND accuracy_pct IS NOT NULL),0) AS internal_accuracy,
                          SUM(accuracy_pct * audited) FILTER (WHERE source_type='EXTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_pct IS NOT NULL),0) AS external_accuracy_wc,
                          SUM(accuracy_woc_pct * audited) FILTER (WHERE source_type='EXTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL),0) AS external_accuracy_woc,
                          SUM(CASE WHEN source_type='EXTERNAL' AND
                            (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                            THEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC * audited ELSE 0 END) /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND
                            (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'),0)
                            AS external_projected_woc,
                          COALESCE(SUM((
                            SELECT SUM(CASE
                              WHEN jsonb_typeof(kv.value)='number' THEN (kv.value #>> '{}')::NUMERIC
                              WHEN jsonb_typeof(kv.value)='string' AND btrim(kv.value #>> '{}') ~ '^[0-9]+([.][0-9]+)?$'
                                THEN btrim(kv.value #>> '{}')::NUMERIC
                              ELSE 0 END)
                            FROM jsonb_each(d.source_details) kv
                            WHERE regexp_replace(lower(kv.key),'[^a-z0-9]','','g')='disputewoc'
                          )) FILTER (WHERE source_type='EXTERNAL'),0) AS disputes
                        FROM daily_biller_accuracy d
                        WHERE project_id=:project_id
                          AND site=:site
                          AND lower(btrim(biller_name))=lower(btrim(:biller_username))
                          AND EXTRACT(YEAR FROM work_date)=:year
                        GROUP BY EXTRACT(MONTH FROM work_date)
                        ORDER BY report_month
                    """), {
                        "project_id": project["id"], "site": g.user["assigned_site"],
                        "biller_username": g.user["biller_username"], "year": year
                    }).mappings().all()
                    by_month = {int(r["report_month"]): dict(r) for r in rows}
                    # ACT External workbooks are project-wide (no biller USER column).
                    # Share those External accuracy values with ACT billers without
                    # attributing project-wide volume or errors to an individual.
                    if project["name"].strip().upper() == "ACT":
                        project_external = conn.execute(text("""
                            SELECT EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                              SUM(accuracy_pct * audited) / NULLIF(SUM(audited) FILTER (WHERE accuracy_pct IS NOT NULL),0) AS external_accuracy_wc,
                              SUM(accuracy_woc_pct * audited) / NULLIF(SUM(audited) FILTER (WHERE accuracy_woc_pct IS NOT NULL),0) AS external_accuracy_woc,
                              SUM(CASE WHEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                                THEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC * audited ELSE 0 END) /
                                NULLIF(SUM(audited) FILTER (WHERE (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'),0)
                                AS external_projected_woc
                            FROM daily_project_accuracy
                            WHERE project_id=:project_id AND site=:site AND source_type='EXTERNAL'
                              AND EXTRACT(YEAR FROM work_date)=:year
                            GROUP BY EXTRACT(MONTH FROM work_date)
                        """), {"project_id":project["id"],"site":g.user["assigned_site"],"year":year}).mappings().all()
                        for project_row in project_external:
                            target = by_month.setdefault(int(project_row["report_month"]), {"report_month":int(project_row["report_month"])})
                            if target.get("external_accuracy_wc") is None:
                                target["external_accuracy_wc"] = project_row["external_accuracy_wc"]
                            if target.get("external_accuracy_woc") is None:
                                target["external_accuracy_woc"] = project_row["external_accuracy_woc"]
                            if target.get("external_projected_woc") is None:
                                target["external_projected_woc"] = project_row["external_projected_woc"]
                    monthly = []
                    for month in range(1, 13):
                        r = by_month.get(month, {})
                        billed = r.get("external_billed")
                        if billed is None:
                            billed = r.get("internal_billed")
                        monthly.append({
                            "month": month_labels[month-1],
                            "billed": float(billed) if billed is not None else None,
                            "audited": float(r["audited"]) if r.get("audited") is not None else None,
                            "errors": float(r["errors"]) if r.get("errors") is not None else None,
                            "disputes": float(r["disputes"]) if r.get("disputes") is not None else None,
                            "internal": float(r["internal_accuracy"]) if r.get("internal_accuracy") is not None else None,
                            "external_wc": float(r["external_accuracy_wc"]) if r.get("external_accuracy_wc") is not None else None,
                            "external_woc": float(r["external_accuracy_woc"]) if r.get("external_accuracy_woc") is not None else None,
                            "external_projected_woc": float(r["external_projected_woc"]) if r.get("external_projected_woc") is not None else None,
                        })
                    def total(key):
                        return sum(r[key] or 0 for r in monthly)
                    project_totals = {"billed":total("billed"),"audited":total("audited"),
                                      "errors":total("errors"),"disputes":total("disputes")}
                    for key in totals:
                        totals[key] += project_totals[key]
                    def latest(key):
                        available = [r[key] for r in monthly if r[key] is not None]
                        return available[-1] if available else None
                    latest_internal, latest_wc, latest_woc = latest("internal"), latest("external_wc"), latest("external_woc")
                    below = []
                    if latest_internal is not None and latest_internal < 97:
                        below.append({"label":"Internal Accuracy","value":latest_internal,"target":97})
                    if latest_wc is not None and latest_wc < 95:
                        below.append({"label":"External Accuracy · WC","value":latest_wc,"target":95})
                    if latest_woc is not None and latest_woc < 95:
                        below.append({"label":"External Accuracy · WOC","value":latest_woc,"target":95})
                    series_defs = [("Internal Accuracy","internal","#2f9b72"),
                                   ("External Accuracy · WC","external_wc","#4568e8"),
                                   ("External Accuracy · WOC","external_woc","#8064d9")]
                    trend_series = []
                    for label, key, color in series_defs:
                        points = []
                        for idx, row in enumerate(monthly):
                            value = row[key]
                            if value is not None:
                                x = 48 + idx * 58
                                y = 204 - ((max(80, min(100, value))-80)*7.2)
                                points.append(f"{x:.1f},{y:.1f}")
                        if points:
                            trend_series.append({"label":label,"color":color,"points":" ".join(points)})
                    project_dashboards.append({
                        "name":project["name"],"monthly":monthly,"totals":project_totals,
                        "latest_internal":latest_internal,"latest_wc":latest_wc,"latest_woc":latest_woc,
                        "below":below,"trend_series":trend_series,"has_data":bool(rows) or bool(by_month)
                    })
        return render_template("biller_dashboard.html",year=year,month_labels=month_labels,
            assigned_projects=assigned_projects,project_dashboards=project_dashboards,
            totals=totals,site=g.user["assigned_site"],db_status="Connected")

    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    selected_rows = []
    project_summaries = []
    comparison_rows = []
    below_target = []
    trend_series = []
    month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    def number(value):
        return float(value) if value is not None else 0.0

    def latest_value(month_rows, key):
        available = [r for r in month_rows if r.get(key) is not None]
        if not available:
            return None
        latest = max(available, key=lambda r: int(r["report_month"]))
        return number(latest[key])

    def make_summary(project, month_rows, selected_site):
        external_wc = latest_value(month_rows, "external_accuracy_wc")
        external_woc = latest_value(month_rows, "external_accuracy_woc")
        external_projected_woc = latest_value(month_rows, "external_projected_woc")
        internal = latest_value(month_rows, "internal_accuracy")
        external_target = 95.0  # SAIA External WC and WOC target
        internal_target = 97.0
        return {
            "project_id": project["id"],
            "project": project["name"],
            "site": selected_site or "All Sites",
            "billed": sum(number(r["billed_processed"]) for r in month_rows),
            "audited": sum(number(r["audited"]) for r in month_rows),
            "errors": sum(number(r["error_count"]) for r in month_rows),
            "disputes": sum(number(r["disputes"]) for r in month_rows),
            "external_wc": external_wc,
            "external_woc": external_woc,
            "external_projected_woc": external_projected_woc,
            "internal": internal,
            "external_target": external_target,
            "internal_target": internal_target,
            "external_below": external_wc is not None and external_wc < external_target,
            "woc_below": external_woc is not None and external_woc < external_target,
            "projected_woc_below": external_projected_woc is not None and external_projected_woc < external_target,
            "internal_below": internal is not None and internal < internal_target,
            "has_data": bool(month_rows),
        }

    # Cache monthly rows for this request. The dashboard previously queried
    # the same project/site repeatedly for summaries, totals, and chart data.
    monthly_rows_cache = {}

    def monthly_rows_for(pid, selected_site):
        cache_key = (int(pid), selected_site)
        if cache_key not in monthly_rows_cache:
            monthly_rows_cache[cache_key] = get_monthly_rows(pid, year, selected_site)
        return monthly_rows_cache[cache_key]

    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_accessible_projects()
            project_id = resolve_project_selection(projects, project_id)
            if project_id is not None and not project_is_accessible(project_id):
                abort(403)
            selected_project = next((p for p in projects if p["id"] == project_id), None)
            if selected_project:
                selected_rows = monthly_rows_for(project_id, site)
                if site is None:
                    for site_name in ("Leyte", "Manila"):
                        site_rows = monthly_rows_for(project_id, site_name)
                        comparison_rows.append(make_summary(selected_project, site_rows, site_name))
                else:
                    comparison_rows.append(make_summary(selected_project, selected_rows, site))
            else:
                for project in projects:
                    project_rows = monthly_rows_for(project["id"], site)
                    project_summaries.append(make_summary(project, project_rows, site))
                comparison_rows = project_summaries

            # Dashboard totals are volume totals only. Accuracy percentages are never
            # averaged across different projects.
            total_rows = [selected_rows] if selected_project else [
                monthly_rows_for(p["id"], site) for p in projects
            ]
            totals = {
                "billed": sum(number(r["billed_processed"]) for group in total_rows for r in group),
                "audited": sum(number(r["audited"]) for group in total_rows for r in group),
                "errors": sum(number(r["error_count"]) for group in total_rows for r in group),
                "disputes": sum(number(r["disputes"]) for group in total_rows for r in group),
            }

            # Keep the existing per-project trend lines and add monthly hover markers.
            # Each marker tooltip reports all three source metrics for that project/month.
            palette = ["#4568e8", "#8064d9", "#2d9eb5", "#d18a35", "#2f9b72", "#c65b78"]
            if selected_project:
                chart_rows = selected_rows
                definitions = [
                    ("External Accuracy - WC", "external_accuracy_wc", palette[0]),
                    ("External Accuracy - WOC", "external_accuracy_woc", palette[1]),
                    ("External Accuracy - Projected WOC", "external_projected_woc", palette[3]),
                    ("Internal Accuracy", "internal_accuracy", palette[2]),
                ]
                for label, key, color in definitions:
                    values = {int(r["report_month"]): number(r[key]) for r in chart_rows if r.get(key) is not None}
                    points, markers = [], []
                    for month_num, value in sorted(values.items()):
                        x = 58 + (month_num - 1) * 59
                        y = 210 - ((max(80, min(100, value)) - 80) * 8)
                        points.append(f"{x:.1f},{y:.1f}")
                        month_row = next((r for r in chart_rows if int(r["report_month"]) == month_num), {})
                        tooltip_values = [
                            ("Internal Accuracy", month_row.get("internal_accuracy")),
                            ("External Accuracy - WC", month_row.get("external_accuracy_wc")),
                            ("External Accuracy - WOC", month_row.get("external_accuracy_woc")),
                            ("External Accuracy - Projected WOC", month_row.get("external_projected_woc")),
                        ]
                        tooltip = [f"{month_labels[month_num-1]}"]
                        tooltip.extend(f"{name}: {float(v):.2f}%" if v is not None else f"{name}: No data"
                                       for name, v in tooltip_values)
                        markers.append({"x": f"{x:.1f}", "y": f"{y:.1f}", "value": f"{value:.2f}", "title": " | ".join(tooltip)})
                    if points:
                        trend_series.append({"label": label, "color": color, "points": " ".join(points), "markers": markers})
            else:
                for index, project in enumerate(projects):
                    chart_rows = monthly_rows_for(project["id"], site)
                    values = {int(r["report_month"]): number(r["external_accuracy_woc"])
                              for r in chart_rows if r.get("external_accuracy_woc") is not None}
                    points, markers = [], []
                    for month_num, value in sorted(values.items()):
                        x = 58 + (month_num - 1) * 59
                        y = 210 - ((max(80, min(100, value)) - 80) * 8)
                        points.append(f"{x:.1f},{y:.1f}")
                        month_row = next((r for r in chart_rows if int(r["report_month"]) == month_num), {})
                        tooltip_values = [
                            ("Internal Accuracy", month_row.get("internal_accuracy")),
                            ("External Accuracy - WC", month_row.get("external_accuracy_wc")),
                            ("External Accuracy - WOC", month_row.get("external_accuracy_woc")),
                            ("External Accuracy - Projected WOC", month_row.get("external_projected_woc")),
                        ]
                        tooltip = [f"{month_labels[month_num-1]}"]
                        tooltip.extend(f"{name}: {float(v):.2f}%" if v is not None else f"{name}: No data"
                                       for name, v in tooltip_values)
                        markers.append({"x": f"{x:.1f}", "y": f"{y:.1f}", "value": f"{value:.2f}", "title": " | ".join(tooltip)})
                    if points:
                        trend_series.append({
                            "label": project["name"], "color": palette[index % len(palette)],
                            "points": " ".join(points), "markers": markers,
                        })

            for summary in comparison_rows:
                if not summary["has_data"]:
                    continue
                for metric, value, target in (
                    ("External Accuracy - WC", summary["external_wc"], summary["external_target"]),
                    ("External Accuracy - WOC", summary["external_woc"], summary["external_target"]),
                    ("External Accuracy - Projected WOC", summary["external_projected_woc"], summary["external_target"]),
                    ("Internal Accuracy", summary["internal"], summary["internal_target"]),
                ):
                    if value is not None and value < target:
                        below_target.append({
                            "project": summary["project"],
                            "site": summary["site"],
                            "metric": metric,
                            "value": value,
                            "target": target,
                        })
        except SQLAlchemyError:
            db_status = "Connection error"
            totals = {"billed": 0, "audited": 0, "errors": 0, "disputes": 0}
    else:
        totals = {"billed": 0, "audited": 0, "errors": 0, "disputes": 0}

    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "dashboard.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        selected_rows=selected_rows,
        totals=totals,
        comparison_rows=comparison_rows,
        below_target=below_target,
        trend_series=trend_series,
        month_labels=month_labels,
        db_status=db_status,
    )

@app.get("/running-accuracy")
def running_accuracy():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_accessible_projects()
            project_id = resolve_project_selection(projects, project_id)
            if project_id is not None and not project_is_accessible(project_id):
                abort(403)
            rows = get_monthly_rows(project_id, year, site)
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "running_accuracy.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        db_status=db_status,
    )

 


def build_monthly_report_data(project_id, site, year, month):
    if not engine or not project_is_accessible(project_id):
        abort(403)
    with engine.begin() as conn:
        ensure_daily_table(conn)
        records = conn.execute(text("""
            SELECT source_type, work_date, biller_name, billed_processed, audited,
                   error_count, accuracy_pct, accuracy_woc_pct, source_details
            FROM daily_biller_accuracy
            WHERE project_id=:project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site=CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date)=:year
              AND EXTRACT(MONTH FROM work_date)=:month
            UNION ALL
            SELECT source_type, work_date, NULL::VARCHAR AS biller_name, billed_processed, audited,
                   error_count, accuracy_pct, accuracy_woc_pct, source_details
            FROM daily_project_accuracy
            WHERE project_id=:project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site=CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date)=:year
              AND EXTRACT(MONTH FROM work_date)=:month
            ORDER BY work_date, source_type, biller_name
        """), {"project_id":project_id,"site":site,"year":year,"month":month}).mappings().all()
    daily = {}
    field_errors = {}
    totals = {
        "billed_processed":0.0,"external_audited":0.0,"external_errors":0.0,
        "internal_audited":0.0,"internal_errors":0.0,
    }
    weighted = {"internal":[0.0,0.0],"external_wc":[0.0,0.0],"external_woc":[0.0,0.0]}
    excluded = {
        "BILLER DISPLAY NAME","SITE","BILLER CLASSIFICATION","_ACT_FIELD_COLUMNS","FIELDS","ERROR CATEGORY",
        "ROOT CAUSE","DATE","USER","NAME","BILLS PROCESSED","AUDITED","ERROR",
        "ACCURACY","PER AUDITED ACCURACY","PER AUDITED ACCURACY - WOC",
    }
    for rec in records:
        day = rec["work_date"]
        row = daily.setdefault(day, {
            "date":day,"billed_processed":None,"external_audited":None,"external_errors":None,
            "_external_billed_processed":None,"_internal_billed_processed":None,
            "internal_audited":None,"internal_errors":None,
            "internal_accuracy":None,"external_wc":None,"external_woc":None,
            "_internal":[0.0,0.0],"_external_wc":[0.0,0.0],"_external_woc":[0.0,0.0],
        })
        source = rec["source_type"]
        audited = float(rec["audited"] or 0)
        error_count = float(rec["error_count"] or 0)
        if source == "EXTERNAL":
            for key, val in (("billed_processed",rec["billed_processed"]),("external_audited",rec["audited"]),("external_errors",rec["error_count"])):
                if val is not None:
                    row[key] = (row[key] or 0.0) + float(val)
                    if key != "billed_processed":
                        totals[key] += float(val)
            if rec["billed_processed"] is not None:
                row["_external_billed_processed"] = (row["_external_billed_processed"] or 0.0) + float(rec["billed_processed"])
            if rec["accuracy_pct"] is not None and audited > 0:
                row["_external_wc"][0] += float(rec["accuracy_pct"])*audited
                row["_external_wc"][1] += audited
                weighted["external_wc"][0] += float(rec["accuracy_pct"])*audited
                weighted["external_wc"][1] += audited
            if rec["accuracy_woc_pct"] is not None and audited > 0:
                row["_external_woc"][0] += float(rec["accuracy_woc_pct"])*audited
                row["_external_woc"][1] += audited
                weighted["external_woc"][0] += float(rec["accuracy_woc_pct"])*audited
                weighted["external_woc"][1] += audited
            details = rec["source_details"] or {}
            # ACT stores its individual field-error columns from Excel column S onward.
            # The parser records those headers explicitly because source_details is JSON
            # and no longer retains the original worksheet column positions.
            act_field_columns = set(details.get("_ACT_FIELD_COLUMNS", []))
            for key, value in details.items():
                normalized = str(key).strip().upper()
                if normalized == "_ACT_FIELD_COLUMNS":
                    continue
                if act_field_columns:
                    if key not in act_field_columns:
                        continue
                elif not normalized.startswith("ZB"):
                    continue
                if normalized in excluded or not re.search(r"[A-Z]", normalized):
                    continue
                try:
                    number = float(str(value).replace(",","").strip())
                    # Only positive numeric values represent field errors.
                    # Zero, blanks, text, and negative values are not counted.
                    if number <= 0:
                        continue
                except (TypeError,ValueError):
                    continue
                field_errors[key] = field_errors.get(key,0.0) + number
        elif source == "INTERNAL":
            if rec["billed_processed"] is not None:
                row["_internal_billed_processed"] = (row["_internal_billed_processed"] or 0.0) + float(rec["billed_processed"])
            for key, val in (("internal_audited",rec["audited"]),("internal_errors",rec["error_count"])):
                if val is not None:
                    row[key] = (row[key] or 0.0) + float(val)
                    totals[key] += float(val)
            if rec["accuracy_pct"] is not None and audited > 0:
                row["_internal"][0] += float(rec["accuracy_pct"])*audited
                row["_internal"][1] += audited
                weighted["internal"][0] += float(rec["accuracy_pct"])*audited
                weighted["internal"][1] += audited
    def pct(pair):
        return pair[0]/pair[1] if pair[1] else None
    daily_rows=[]
    for day,row in sorted(daily.items()):
        # Prefer External billed-processed totals; use Internal only when External
        # has no billed-processed value for that date.
        external_billed = row.pop("_external_billed_processed")
        internal_billed = row.pop("_internal_billed_processed")
        row["billed_processed"] = external_billed if external_billed is not None else internal_billed
        if row["billed_processed"] is not None:
            totals["billed_processed"] += row["billed_processed"]
        row["internal_accuracy"]=pct(row.pop("_internal"))
        row["external_wc"]=pct(row.pop("_external_wc"))
        row["external_woc"]=pct(row.pop("_external_woc"))
        daily_rows.append(row)
    project = next((p for p in get_accessible_projects() if int(p["id"])==int(project_id)),None)
    return {
        "project":project["name"] if project else "Project",
        "site":site or "All Sites","year":year,"month":month,
        "daily_rows":daily_rows,"totals":totals,"field_errors":sorted(field_errors.items(),key=lambda x:(-x[1],x[0].lower())),
        "internal_accuracy":pct(weighted["internal"]),
        "external_wc":pct(weighted["external_wc"]),
        "external_woc":pct(weighted["external_woc"]),
    }


@app.get("/monthly-reports")
def monthly_reports():
    current_year=datetime.now().year
    year=request.args.get("year",current_year,type=int)
    month=request.args.get("month",datetime.now().month,type=int)
    project_id=request.args.get("project_id",type=int)
    site=request.args.get("site") or None
    if site not in (None,"Leyte","Manila"): site=None
    projects=get_accessible_projects()
    project_id=resolve_project_selection(projects, project_id)
    if project_id is not None and not project_is_accessible(project_id): abort(403)
    report=None
    db_status="Not configured"
    if engine:
        try:
            with engine.connect() as conn: conn.execute(text("SELECT 1"))
            db_status="Connected"
            if project_id is not None:
                report=build_monthly_report_data(project_id,site,year,month)
        except SQLAlchemyError:
            db_status="Connection error"
    return render_template("monthly_reports.html",projects=projects,project_id=project_id,site=site,
        year=year,month=month,sites=["Leyte","Manila"],report=report,db_status=db_status,
        year_options=list(range(current_year-3,current_year+2)),
        month_options=[{"number":i,"name":date(2000,i,1).strftime("%B")} for i in range(1,13)])


@app.get("/monthly-reports/export/<format>")
def monthly_reports_export(format):
    if format not in ("xlsx","pdf"): abort(404)
    project_id=request.args.get("project_id",type=int)
    year=request.args.get("year",type=int)
    month=request.args.get("month",type=int)
    site=request.args.get("site") or None
    if site not in (None,"Leyte","Manila"): site=None
    if not project_id or not year or not month or month not in range(1,13):
        abort(400)
    report=build_monthly_report_data(project_id,site,year,month)
    filename=f"Monthly_Report_{re.sub(r'[^A-Za-z0-9_-]+','_',report['project'])}_{year}_{month:02d}"
    if format=="xlsx":
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
        wb=Workbook()
        ws=wb.active; ws.title="Monthly Summary"
        ws.append(["MONTHLY PERFORMANCE REPORT"])
        ws.append(["Project",report["project"],"Site",report["site"],"Period",f"{date(year,month,1).strftime('%B')} {year}"])
        ws.append([])
        ws.append(["Metric","Value"])
        for label,key in [
            ("Bills Processed","billed_processed"),("External Audited","external_audited"),
            ("External Errors","external_errors"),("Internal Audited","internal_audited"),
            ("Internal Errors","internal_errors"),("Internal Accuracy","internal_accuracy"),
            ("External Accuracy - WC","external_wc"),("External Accuracy - WOC","external_woc")]:
            value=report["totals"].get(key) if key in report["totals"] else report.get(key)
            ws.append([label, value if value is not None else ""])
        ws.append([])
        ws.append(["DAILY BREAKDOWN"])
        headers=["Date","Bills Processed (External / Internal fallback)","Audited (External)","Errors (External)",
                 "Audited (Internal)","Errors (Internal)","Internal Accuracy","External WC","External WOC"]
        ws.append(headers)
        for r in report["daily_rows"]:
            ws.append([r["date"],r["billed_processed"],r["external_audited"],r["external_errors"],
                r["internal_audited"],r["internal_errors"],r["internal_accuracy"],r["external_wc"],r["external_woc"]])
        field=wb.create_sheet("External Field Errors")
        field.append(["Field","Error Count"])
        for name,count in report["field_errors"]: field.append([name,count])
        for sheet in wb.worksheets:
            sheet.freeze_panes="A5" if sheet==ws else "A2"
            sheet.auto_filter.ref=sheet.dimensions
            for cell in sheet[1]:
                cell.font=Font(bold=True,color="FFFFFF")
                cell.fill=PatternFill("solid",fgColor="17365D")
            for col in sheet.columns:
                width=min(34,max(12,max(len(str(c.value or "")) for c in col)+2))
                sheet.column_dimensions[get_column_letter(col[0].column)].width=width
            for row_cells in sheet.iter_rows():
                for cell in row_cells:
                    cell.alignment=Alignment(vertical="center")
        for row in ws.iter_rows(min_row=5):
            if row[0].value in ("Internal Accuracy","External Accuracy - WC","External Accuracy - WOC") and isinstance(row[1].value,(int,float)):
                row[1].number_format='0.00"%"'
        output=BytesIO(); wb.save(output); output.seek(0)
        from flask import send_file
        return send_file(output,as_attachment=True,download_name=filename+".xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import landscape, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    output=BytesIO()
    doc=SimpleDocTemplate(output,pagesize=landscape(A4),rightMargin=12*mm,leftMargin=12*mm,topMargin=12*mm,bottomMargin=12*mm)
    styles=getSampleStyleSheet()
    story=[Paragraph("Monthly Performance Report",styles["Title"]),
           Paragraph(f"{report['project']} · {report['site']} · {date(year,month,1).strftime('%B %Y')}",styles["Normal"]),Spacer(1,8)]
    def fmt(v): return f"{float(v):,.2f}%" if v is not None else "—"
    summary_data=[["Metric","Value"],
        ["Bills Processed",f"{report['totals']['billed_processed']:,.0f}"],
        ["External Audited",f"{report['totals']['external_audited']:,.0f}"],
        ["External Errors",f"{report['totals']['external_errors']:,.0f}"],
        ["Internal Audited",f"{report['totals']['internal_audited']:,.0f}"],
        ["Internal Errors",f"{report['totals']['internal_errors']:,.0f}"],
        ["Internal Accuracy",fmt(report["internal_accuracy"])],
        ["External Accuracy - WC",fmt(report["external_wc"])],
        ["External Accuracy - WOC",fmt(report["external_woc"])]]
    summary=Table(summary_data,colWidths=[65*mm,35*mm])
    summary.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#17365D")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.HexColor("#d8e0ea")),("PADDING",(0,0),(-1,-1),5)]))
    story.extend([summary,Spacer(1,10),Paragraph("Daily Breakdown",styles["Heading2"])])
    daily_data=[["Date","Bills Proc. (Ext./Int.)","Ext. Audited","Ext. Errors","Int. Audited","Int. Errors","Internal","Ext. WC","Ext. WOC"]]
    for r in report["daily_rows"]:
        daily_data.append([r["date"].strftime("%b %d"),f"{r['billed_processed'] or 0:,.0f}",f"{r['external_audited'] or 0:,.0f}",
            f"{r['external_errors'] or 0:,.0f}",f"{r['internal_audited'] or 0:,.0f}",f"{r['internal_errors'] or 0:,.0f}",
            fmt(r["internal_accuracy"]),fmt(r["external_wc"]),fmt(r["external_woc"])])
    daily=Table(daily_data,repeatRows=1)
    daily.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#eaf0f7")),("GRID",(0,0),(-1,-1),.25,colors.HexColor("#d8e0ea")),("FONTSIZE",(0,0),(-1,-1),7),("PADDING",(0,0),(-1,-1),4)]))
    story.extend([daily,Spacer(1,10),Paragraph("External Field Error Counts",styles["Heading2"])])
    fields=[["Field","Error Count"]]+[[name,f"{count:,.0f}"] for name,count in report["field_errors"]]
    ft=Table(fields,repeatRows=1,colWidths=[110*mm,35*mm])
    ft.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#eaf0f7")),("GRID",(0,0),(-1,-1),.25,colors.HexColor("#d8e0ea")),("PADDING",(0,0),(-1,-1),4)]))
    story.append(ft); doc.build(story); output.seek(0)
    from flask import send_file
    return send_file(output,as_attachment=True,download_name=filename+".pdf",mimetype="application/pdf")


@app.get("/accuracy-trends")
def accuracy_trends():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status, projects = "Not configured", []
    monthly, summaries, insights = {}, [], []
    month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    palette = ["#2463eb", "#8064d9", "#0f9f91", "#d18a35", "#c65353", "#2d9eb5"]
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                project_ids = [int(p["id"]) for p in projects]
                if project_ids:
                    records = conn.execute(text("""
                        SELECT project_id, source_type,
                               EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                               SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN accuracy_pct * audited ELSE 0 END)
                                 / NULLIF(SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END), 0) AS accuracy,
                               SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END) AS accuracy_weight,
                               SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN accuracy_woc_pct * audited ELSE 0 END)
                                 / NULLIF(SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END), 0) AS accuracy_woc,
                               SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END) AS accuracy_woc_weight
                        FROM daily_biller_accuracy
                        WHERE project_id = ANY(:project_ids)
                          AND (:project_id IS NULL OR project_id = :project_id)
                          AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
                          AND EXTRACT(YEAR FROM work_date) = :year
                        GROUP BY project_id, source_type, EXTRACT(MONTH FROM work_date)
                        ORDER BY project_id, source_type, report_month
                    """), {"project_ids":project_ids,"project_id":project_id,"site":site,"year":year}).mappings().all()
                    for rec in records:
                        pid, month, source = int(rec["project_id"]), int(rec["report_month"]), rec["source_type"]
                        monthly.setdefault(pid, {}).setdefault(month, {})[source] = {
                            "accuracy": float(rec["accuracy"]) if rec["accuracy"] is not None else None,
                            "weight": float(rec["accuracy_weight"] or 0),
                            "accuracy_woc": float(rec["accuracy_woc"]) if rec["accuracy_woc"] is not None else None,
                            "accuracy_woc_weight": float(rec["accuracy_woc_weight"] or 0),
                        }
                    chosen = [p for p in projects if project_id is None or int(p["id"]) == project_id]
                    for project in chosen:
                        pid = int(project["id"])
                        pmonths = monthly.get(pid, {})
                        sums = {"internal":[0.0,0.0],"external_wc":[0.0,0.0],"external_woc":[0.0,0.0]}
                        month_rows = []
                        for m in range(1,13):
                            data = pmonths.get(m,{})
                            internal, external = data.get("INTERNAL",{}), data.get("EXTERNAL",{})
                            iv, ev, ew = internal.get("accuracy"), external.get("accuracy"), external.get("accuracy_woc")
                            for key,value,weight in (
                                ("internal",iv,internal.get("weight",0)),
                                ("external_wc",ev,external.get("weight",0)),
                                ("external_woc",ew,external.get("accuracy_woc_weight",0)),
                            ):
                                if value is not None:
                                    sums[key][0] += value * weight
                                    sums[key][1] += weight
                            if data:
                                month_rows.append({
                                    "month_name":month_labels[m-1],"internal":iv,"external_wc":ev,"external_woc":ew,
                                    "internal_status":"ON TARGET" if iv is not None and iv >= 97 else ("BELOW TARGET" if iv is not None else "NO DATA"),
                                    "external_status":"ON TARGET" if ev is not None and ev >= 95 else ("BELOW TARGET" if ev is not None else "NO DATA"),
                                })
                        avg = lambda pair: pair[0]/pair[1] if pair[1] else None
                        summaries.append({"project_id":pid,"project":project["name"],"internal":avg(sums["internal"]),
                                          "external_wc":avg(sums["external_wc"]),"external_woc":avg(sums["external_woc"]),
                                          "month_rows":month_rows})
                        for label,key,source,metric,target in (
                            ("Internal","internal","INTERNAL","accuracy",97.0),
                            ("External WC","external_wc","EXTERNAL","accuracy",95.0),
                            ("External WOC","external_woc","EXTERNAL","accuracy_woc",95.0),
                        ):
                            vals=[]
                            for m in range(1,13):
                                v=pmonths.get(m,{}).get(source,{}).get(metric)
                                if v is not None: vals.append((m,v))
                            if len(vals)>=2:
                                pm,pv=vals[-2]; lm,lv=vals[-1]; delta=lv-pv
                                insights.append({"project":project["name"],"metric":label,"previous_month":month_labels[pm-1],
                                    "latest_month":month_labels[lm-1],"latest":lv,"delta":delta,
                                    "direction":"Improved" if delta>0.00005 else ("Declined" if delta < -0.00005 else "Unchanged")})
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    selected_summary = next((s for s in summaries if s["project_id"] == project_id), None)
    def series_for(source, metric, series_color=None):
        output=[]
        chosen=[p for p in projects if project_id is None or int(p["id"]) == project_id]
        for idx,project in enumerate(chosen):
            points=[]
            markers=[]
            month_values=[]
            available_values=[]
            for m in range(1,13):
                value=monthly.get(int(project["id"]),{}).get(m,{}).get(source,{}).get(metric)
                month_values.append({"month":month_labels[m-1],"value":float(value) if value is not None else None})
                if value is not None:
                    available_values.append(float(value))
                    x=65+(m-1)*60
                    y=270-(max(70,min(100,value))-70)*(200/30)
                    points.append(f"{x:.1f},{y:.1f}")
                    markers.append({"x":f"{x:.1f}","y":f"{y:.1f}","value":f"{value:.2f}","month":month_labels[m-1]})
            if points:
                output.append({"label":project["name"],"color":series_color or palette[idx%len(palette)],
                               "points":" ".join(points),"markers":markers,"months":month_values,
                               "latest":available_values[-1] if available_values else None})
        return output
    return render_template("accuracy_trends.html",year=year,project_id=project_id,site=site,sites=["Leyte","Manila"],
        projects=projects,selected_project=selected_project,selected_summary=selected_summary,summaries=summaries,
        insights=insights,month_labels=month_labels,internal_series=series_for("INTERNAL","accuracy"),
        external_wc_series=series_for("EXTERNAL","accuracy","#2463eb"),external_woc_series=series_for("EXTERNAL","accuracy_woc","#0f9f91"),
        db_status=db_status,year_options=list(range(current_year-2,current_year+2)))

@app.get("/biller-classification")
def biller_classification():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    source_type = (request.args.get("source_type") or "EXTERNAL").upper()
    if source_type not in ("EXTERNAL", "INTERNAL"):
        source_type = "EXTERNAL"
    if site not in (None, "Leyte", "Manila"):
        site = None

    db_status = "Not configured"
    projects, monthly_averages = [], {}
    classification_names = ["Seasoned", "Intermediate", "Trainees"]
    months = [
        {"number": 1, "name": "Jan"}, {"number": 2, "name": "Feb"},
        {"number": 3, "name": "Mar"}, {"number": 4, "name": "Apr"},
        {"number": 5, "name": "May"}, {"number": 6, "name": "Jun"},
        {"number": 7, "name": "Jul"}, {"number": 8, "name": "Aug"},
        {"number": 9, "name": "Sep"}, {"number": 10, "name": "Oct"},
        {"number": 11, "name": "Nov"}, {"number": 12, "name": "Dec"},
    ]
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                project_ids = [int(p["id"]) for p in projects]
                if project_ids:
                    result = conn.execute(text("""
                        WITH external_classification AS (
                            SELECT DISTINCT ON (
                                d.project_id, COALESCE(d.site, ''),
                                EXTRACT(MONTH FROM d.work_date)::INTEGER,
                                lower(d.biller_name)
                            )
                                d.project_id, d.site,
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                lower(d.biller_name) AS biller_key,
                                CASE
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) = 'seasoned' THEN 'Seasoned'
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) = 'intermediate' THEN 'Intermediate'
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) IN ('trainee', 'trainees') THEN 'Trainees'
                                    ELSE NULL
                                END AS classification
                            FROM daily_biller_accuracy d
                            WHERE d.source_type = 'EXTERNAL'
                              AND d.project_id = ANY(:project_ids)
                              AND (:project_id IS NULL OR d.project_id = :project_id)
                              AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                            ORDER BY d.project_id, COALESCE(d.site, ''),
                                EXTRACT(MONTH FROM d.work_date)::INTEGER,
                                lower(d.biller_name), d.work_date DESC, d.imported_at DESC
                        ),
                        selected_accuracy AS (
                            SELECT
                                d.project_id, d.site,
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                lower(d.biller_name) AS biller_key,
                                d.accuracy_pct
                            FROM daily_biller_accuracy d
                            WHERE d.source_type = :source_type
                              AND d.project_id = ANY(:project_ids)
                              AND (:project_id IS NULL OR d.project_id = :project_id)
                              AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                              AND d.accuracy_pct IS NOT NULL
                        )
                        SELECT c.classification, a.report_month,
                               AVG(a.accuracy_pct) AS average_accuracy
                        FROM selected_accuracy a
                        JOIN external_classification c
                          ON c.project_id = a.project_id
                         AND COALESCE(c.site, '') = COALESCE(a.site, '')
                         AND c.report_month = a.report_month
                         AND c.biller_key = a.biller_key
                        WHERE c.classification IS NOT NULL
                        GROUP BY c.classification, a.report_month
                        ORDER BY c.classification, a.report_month
                    """), {
                        "project_ids": project_ids,
                        "project_id": project_id,
                        "site": site,
                        "year": year,
                        "source_type": source_type,
                    }).mappings().all()
                    for row in result:
                        monthly_averages.setdefault(row["classification"], {})[
                            int(row["report_month"])
                        ] = float(row["average_accuracy"]) if row["average_accuracy"] is not None else None
        except SQLAlchemyError:
            db_status = "Connection error"

    classification_rows = [
        {"name": name, "values": monthly_averages.get(name, {})}
        for name in classification_names
    ]
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "biller_classification.html",
        projects=projects,
        project_id=project_id,
        selected_project=selected_project,
        site=site,
        sites=["Leyte", "Manila"],
        source_type=source_type,
        year=year,
        year_options=list(range(current_year - 2, current_year + 2)),
        months=months,
        classification_rows=classification_rows,
        db_status=db_status,
    )


@app.get("/accuracy-per-field")
def accuracy_per_field():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                if project_id is not None:
                    # Derive the field list from the individual ZB/ZC columns
                    # actually present in imported EXTERNAL source_details.
                    # SAIA's field accuracy uses the project's audited denominator;
                    # other projects retain counts only until their own formula is confirmed.
                    rows = conn.execute(
                        text("""
                            WITH monthly_audited AS (
                                SELECT
                                    EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                                    SUM(audited) AS audited_total
                                FROM daily_biller_accuracy
                                WHERE project_id = :project_id
                                  AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
                                  AND source_type = 'EXTERNAL'
                                  AND EXTRACT(YEAR FROM work_date) = :year
                                GROUP BY EXTRACT(MONTH FROM work_date)
                            ),
                            monthly_field_errors AS (
                                SELECT
                                    EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                    kv.key AS field_name,
                                    SUM(
                                        CASE
                                            WHEN jsonb_typeof(kv.value) = 'number'
                                                THEN (kv.value #>> '{}')::NUMERIC
                                            WHEN jsonb_typeof(kv.value) = 'string'
                                                 AND (kv.value #>> '{}') ~ '^[0-9]+([.][0-9]+)?$'
                                                THEN (kv.value #>> '{}')::NUMERIC
                                            ELSE 0
                                        END
                                    ) AS error_count
                                FROM daily_biller_accuracy d
                                CROSS JOIN LATERAL jsonb_each(d.source_details) AS kv(key, value)
                                WHERE d.project_id = :project_id
                                  AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                                  AND d.source_type = 'EXTERNAL'
                                  AND EXTRACT(YEAR FROM d.work_date) = :year
                                  AND regexp_replace(lower(kv.key), '[^a-z0-9]', '', 'g') ~ '^(zb|zc)[0-9]+'
                                GROUP BY EXTRACT(MONTH FROM d.work_date), kv.key
                            )
                            SELECT
                                f.report_month,
                                f.field_name,
                                f.error_count,
                                a.audited_total,
                                CASE
                                    WHEN :is_saia AND a.audited_total > 0
                                        THEN ((a.audited_total - f.error_count) / a.audited_total) * 100
                                    ELSE NULL
                                END AS field_accuracy
                            FROM monthly_field_errors f
                            LEFT JOIN monthly_audited a
                              ON a.report_month = f.report_month
                            ORDER BY f.field_name, f.report_month
                        """),
                        {
                            "project_id": project_id,
                            "year": year,
                            "site": site,
                            "is_saia": bool(next(
                                (str(p["name"]).strip().upper() == "SAIA" for p in projects if p["id"] == project_id),
                                False
                            )),
                        },
                    ).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    field_names = sorted({r["field_name"] for r in rows})
    return render_template(
        "accuracy_per_field.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        field_names=field_names,
        db_status=db_status,
    )

# Daily source imports are stored independently for INTERNAL and EXTERNAL.
# This additive table does not alter or delete existing monthly/history tables.
def ensure_daily_table(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            billed_processed NUMERIC(14,2) NOT NULL,
            audited NUMERIC(14,2) NOT NULL,
            error_count NUMERIC(14,2) NOT NULL,
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date)
        )
    """))
    # New per-biller table is additive: existing daily_accuracy rows remain intact.
    # Monthly reporting prefers biller-level rows for a date, falling back to legacy rows
    # only when that source/date has no biller-level imports.
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_biller_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            biller_name VARCHAR(120) NOT NULL,
            billed_processed NUMERIC(14,2),
            audited NUMERIC(14,2),
            error_count NUMERIC(14,2),
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date, biller_name)
        )
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ADD COLUMN IF NOT EXISTS source_details JSONB NOT NULL DEFAULT '{}'::jsonb
    """))
    conn.execute(text("""
        ALTER TABLE daily_accuracy ADD COLUMN IF NOT EXISTS site VARCHAR(20)
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy ADD COLUMN IF NOT EXISTS site VARCHAR(20)
    """))
    # Backfill from workbook SITE metadata only; records without a source value remain NULL.
    conn.execute(text("""
        UPDATE daily_biller_accuracy
        SET site = CASE
            WHEN lower(btrim(source_details ->> 'SITE')) IN ('leyte','manila')
                THEN initcap(lower(btrim(source_details ->> 'SITE')))
            ELSE site
        END
        WHERE site IS NULL AND source_details ? 'SITE'
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        DROP CONSTRAINT IF EXISTS daily_biller_accuracy_project_id_source_type_work_date_biller_name_key
    """))
    conn.execute(text("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_daily_biller_accuracy_site
        ON daily_biller_accuracy(project_id, source_type, work_date, biller_name, site)
    """))
    conn.execute(text("""
        ALTER TABLE daily_accuracy
        DROP CONSTRAINT IF EXISTS daily_accuracy_project_id_source_type_work_date_key
    """))
    conn.execute(text("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_daily_accuracy_site
        ON daily_accuracy(project_id, source_type, work_date, site)
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ADD COLUMN IF NOT EXISTS accuracy_pct NUMERIC(9,4),
        ADD COLUMN IF NOT EXISTS accuracy_woc_pct NUMERIC(9,4),
        ADD COLUMN IF NOT EXISTS source_details JSONB NOT NULL DEFAULT '{}'::jsonb
    """))
    # Blank source values are valid: preserve the row and store NULL, never calculate a substitute.
    # Relaxing NOT NULL is additive and preserves every existing imported record.
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ALTER COLUMN billed_processed DROP NOT NULL,
        ALTER COLUMN audited DROP NOT NULL,
        ALTER COLUMN error_count DROP NOT NULL
    """))
    # Project-wide ACT External rows are stored separately from individual biller rows.
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_project_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            site VARCHAR(20) NOT NULL,
            billed_processed NUMERIC(14,2),
            audited NUMERIC(14,2),
            error_count NUMERIC(14,2),
            disputes NUMERIC(14,2),
            accuracy_pct NUMERIC(9,4),
            accuracy_woc_pct NUMERIC(9,4),
            source_details JSONB NOT NULL DEFAULT '{}'::jsonb,
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date, site)
        )
    """))
    conn.execute(text("ALTER TABLE daily_project_accuracy ADD COLUMN IF NOT EXISTS disputes NUMERIC(14,2)"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_import_history (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            source_file VARCHAR(255) NOT NULL,
            rows_read INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            status VARCHAR(20) NOT NULL,
            notes TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("ALTER TABLE daily_import_history ADD COLUMN IF NOT EXISTS project_id BIGINT REFERENCES projects(id)"))


HEADER_ALIASES = {}

INTERNAL_DETAIL_EXCLUSIONS = {
    "date", "name", "user", "billsprocessed", "audited", "error", "accuracy",
}
EXTERNAL_DETAIL_EXCLUSIONS = {
    "fields", "errorcategory", "rootcause", "date", "name", "user",
    "billsprocessed", "audited", "error", "perauditedaccuracy",
    "perauditedaccuracywoc",
}


def normalized_header(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").strip().lower())


def parse_work_date(value):
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (int, float)):
        from openpyxl.utils.datetime import from_excel
        return from_excel(value).date().isoformat()
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Missing DATE")
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%m/%d/%y", "%d/%m/%Y", "%d-%b-%Y", "%b %d, %Y"):
        try:
            return datetime.strptime(raw, fmt).date().isoformat()
        except ValueError:
            continue
    raise ValueError(f"Unrecognized DATE: {raw}")


def parse_number(value, label, non_numeric_as_blank=False):
    if value is None or str(value).strip() == "":
        return None
    try:
        number = float(str(value).replace(",", "").replace("%", "").strip())
    except (TypeError, ValueError):
        if non_numeric_as_blank:
            return None
        raise ValueError(f"{label} must be numeric")
    if number < 0:
        raise ValueError(f"{label} cannot be negative")
    # Source zeroes represent blank/unreported values in imported workbooks.
    return None if number == 0 else number


def is_zero_import_value(value):
    """True for numeric zero values (including numeric strings and 0%)."""
    if value is None or isinstance(value, bool):
        return False
    try:
        return float(str(value).replace(",", "").replace("%", "").strip()) == 0
    except (TypeError, ValueError):
        return False


def read_ods_stream(raw):
    """Read every ODS worksheet so imports can locate the actual data sheet."""
    table_ns = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}"
    office_ns = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
    text_ns = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"
    cell_tags = {table_ns + "table-cell", table_ns + "covered-table-cell"}
    try:
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            root = ET.fromstring(archive.read("content.xml"))
    except (zipfile.BadZipFile, KeyError, ET.ParseError, ValueError) as exc:
        raise ValueError(f"Unable to read ODS workbook: {exc}")

    sheets = []
    spreadsheet = root.find(office_ns + "body")
    spreadsheet = spreadsheet.find(office_ns + "spreadsheet") if spreadsheet is not None else None
    if spreadsheet is None:
        raise ValueError("Workbook has no worksheets or data")

    for table in spreadsheet.findall(table_ns + "table"):
        sheet_name = table.get(table_ns + "name", f"Sheet {len(sheets) + 1}")
        table_rows = []
        for row in table.findall(table_ns + "table-row"):
            values = []
            for cell in list(row):
                if cell.tag not in cell_tags:
                    continue
                repeat = int(cell.get(table_ns + "number-columns-repeated", "1") or "1")
                repeat = max(1, min(repeat, 1000))
                value_type = cell.get(office_ns + "value-type", "")
                value = cell.get(office_ns + "value")
                if value_type in ("float", "currency", "percentage") and value is not None:
                    try:
                        number = float(value)
                        value = int(number) if number.is_integer() else number
                    except ValueError:
                        pass
                elif value_type == "boolean":
                    value = cell.get(office_ns + "boolean-value") == "true"
                elif value_type == "date":
                    value = cell.get(office_ns + "date-value") or value
                elif value_type in ("string", "") or value is None:
                    paragraphs = ["".join(p.itertext()) for p in cell.iter(text_ns + "p")]
                    text_value = "\n".join(paragraphs).strip()
                    value = text_value if text_value else value
                values.extend([value] * repeat)
            row_repeat = int(row.get(table_ns + "number-rows-repeated", "1") or "1")
            table_rows.extend([values] * max(1, min(row_repeat, 1000)))
        sheets.append((sheet_name, table_rows))
    if not sheets:
        raise ValueError("Workbook has no worksheets or data")
    return sheets


def read_workbook_rows(file_storage, source_type=None, selected_project=None):
    filename = (file_storage.filename or "").lower()
    raw = file_storage.read()
    tables = []
    if filename.endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(BytesIO(raw), read_only=True, data_only=True)
        if not wb.worksheets:
            raise ValueError("Workbook has no worksheets")
        for ws in wb.worksheets:
            tables.append((ws.title, list(ws.iter_rows(values_only=True))))
        wb.close()
    elif filename.endswith(".ods"):
        tables.extend(read_ods_stream(raw))
    else:
        raise ValueError("Only .xlsx and .ods files are supported.")

    project_wide_act = (
        str(source_type or "").upper() == "EXTERNAL"
        and normalized_header(selected_project) == "act"
    )

    def header_score(row):
        found = {normalized_header(value) for value in row if value is not None}
        required = {"date", "billsprocessed", "audited", "error", "site"}
        if str(source_type or "").upper() == "INTERNAL":
            required.add("accuracy")
            biller_present = "user" in found or "name" in found
            return len(required.intersection(found)) + int(biller_present), len(required) + 1
        if project_wide_act:
            required.update({"perauditedaccuracy", "perauditedaccuracywoc"})
            return len(required.intersection(found)), len(required)
        required.update({"perauditedaccuracy", "perauditedaccuracywoc"})
        biller_present = "user" in found or "name" in found
        return len(required.intersection(found)) + int(biller_present), len(required) + 1

    # Workbooks may have a cover/instructions sheet or title rows above the
    # actual column headings. Locate the worksheet and row containing the
    # expected import headers instead of assuming the active sheet's first row.
    best = None
    for sheet_name, table_rows in tables:
        for row_index, candidate in enumerate(table_rows[:30]):
            score, maximum = header_score(candidate or [])
            if best is None or score > best["score"]:
                best = {
                    "score": score,
                    "maximum": maximum,
                    "sheet": sheet_name,
                    "rows": table_rows,
                    "header_index": row_index,
                }
            if score == maximum:
                break

    if best and best["score"] >= min(4, best["maximum"]):
        header_index = best["header_index"]
        headers = best["rows"][header_index]
        rows = best["rows"][header_index + 1:]
    else:
        # Preserve the existing validation message when no recognizable
        # header row is present.
        headers, rows = tables[0][1][0], tables[0][1][1:]

    if not headers:
        raise ValueError("The workbook does not contain a recognizable header row. Check the selected worksheet.")
    return list(headers), rows

def parse_daily_workbook(file_storage, source_type, selected_project):
    headers, data_rows = read_workbook_rows(file_storage, source_type, selected_project)
    positions = {}
    for i, heading in enumerate(headers):
        key = normalized_header(heading)
        if key and key not in positions:
            positions[key] = i

    def find(*names):
        for name in names:
            if normalized_header(name) in positions:
                return positions[normalized_header(name)]
        return None

    date_i, billed_i, audited_i, error_i = (
        find("DATE"), find("BILLS PROCESSED"), find("AUDITED"), find("ERROR")
    )
    site_i = find("SITE")
    dispute_i = find("DISPUTE - WOC", "DISPUTE WOC")
    user_i, name_i = find("USER"), find("NAME")
    biller_i = user_i if user_i is not None else name_i
    project_wide_act = source_type == "EXTERNAL" and normalized_header(selected_project) == "act"
    if source_type == "INTERNAL":
        accuracy_i = find("ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "ACCURACY": accuracy_i}
        excluded = INTERNAL_DETAIL_EXCLUSIONS
    else:
        accuracy_i = find("PER AUDITED ACCURACY")
        accuracy_woc_i = find("PER AUDITED ACCURACY - WOC")
        required = {"DATE": date_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i,
                    "PER AUDITED ACCURACY": accuracy_i,
                    "PER AUDITED ACCURACY - WOC": accuracy_woc_i}
        if not project_wide_act:
            required["USER or NAME"] = biller_i
        excluded = EXTERNAL_DETAIL_EXCLUSIONS
    if site_i is None:
        required["SITE"] = None
    missing = [k for k,v in required.items() if v is None]
    if missing:
        raise ValueError(f"{source_type} workbook is missing required column(s): "+", ".join(missing))

    def value_at(row, idx):
        return row[idx] if idx is not None and idx < len(row) else None

    parsed, errors = [], []
    for row_no,row in enumerate(data_rows,start=2):
        if not row or all(v is None or str(v).strip()=="" for v in row):
            continue
        try:
            biller = str(value_at(row,biller_i) or "").strip() if biller_i is not None else ""
            if not project_wide_act and not biller:
                continue
            display_name = str(value_at(row,name_i) or "").strip() if name_i is not None else biller
            site_value = str(value_at(row, site_i) or "").strip()
            if site_value.casefold() not in ("leyte", "manila"):
                raise ValueError(f"SITE must be Leyte or Manila (found: {site_value or 'blank'})")
            site_value = "Leyte" if site_value.casefold() == "leyte" else "Manila"
            details={}
            if display_name:
                details["Biller Display Name"] = display_name
            details["SITE"] = site_value
            classification_value = str(value_at(row, find("BILLER CLASSIFICATION")) or "").strip() if source_type == "EXTERNAL" else None
            if project_wide_act:
                # ACT field-error columns begin at Excel column S (1-based).
                details["_ACT_FIELD_COLUMNS"] = [
                    str(heading).strip()[:120]
                    for idx, heading in enumerate(headers)
                    if idx >= 18 and str(heading or "").strip()
                ]
            for idx,heading in enumerate(headers):
                key=normalized_header(heading)
                if not key or key in excluded or idx>=len(row):
                    continue
                v=row[idx]
                if v is None or str(v).strip()=="" or is_zero_import_value(v):
                    continue
                if isinstance(v,(datetime,date)):
                    v=v.isoformat()
                elif not isinstance(v,(str,int,float,bool)):
                    v=str(v)
                details[str(heading).strip()[:120]]=v
            if source_type == "EXTERNAL":
                details["BILLER CLASSIFICATION"] = classification_value
            accuracy=parse_number(value_at(row,accuracy_i),"Source Accuracy")
            accuracy_woc = None
            if source_type == "EXTERNAL":
                accuracy_woc = parse_number(value_at(row,accuracy_woc_i),"Source Accuracy - WOC")
            if accuracy is not None and accuracy>100:
                raise ValueError("Source Accuracy cannot exceed 100")
            if accuracy_woc is not None and accuracy_woc>100:
                raise ValueError("Source Accuracy - WOC cannot exceed 100")
            parsed.append({
                "biller_name":(biller[:120] if biller else None),"display_name":display_name[:120],
                "project":selected_project,"site":site_value,"work_date":parse_work_date(value_at(row,date_i)),
                "billed_processed":parse_number(
                    value_at(row,billed_i),"BILLS PROCESSED",non_numeric_as_blank=True
                ),
                "audited":parse_number(
                    value_at(row,audited_i),"AUDITED",non_numeric_as_blank=True
                ),
                "error_count":parse_number(value_at(row,error_i),"ERROR"),
                "disputes":parse_number(value_at(row,dispute_i),"DISPUTE - WOC") if source_type == "EXTERNAL" else None,
                "accuracy_pct":accuracy,"accuracy_woc_pct":accuracy_woc,
                "source_details":details,"row_number":row_no,
            })
        except (ValueError,IndexError) as exc:
            errors.append(f"Row {row_no}: {exc}")
    if not parsed and not errors:
        raise ValueError("No biller data rows found below the headers")
    if errors:
        raise ValueError(" | ".join(errors[:10]))
    if len(parsed)>10000:
        raise ValueError("Maximum 10,000 biller rows per upload")
    return parsed


@app.route("/upload/<source_type>", methods=["GET", "POST"])
def daily_upload(source_type):
    source_type=source_type.upper()
    if source_type not in ("INTERNAL","EXTERNAL"):
        return "Not found",404
    if not engine:
        flash("Database is not configured.","error")
        return render_template("daily_upload.html",source_type=source_type,db_status="Not configured",preview=None,projects=[])
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            projects=get_accessible_projects()
    except SQLAlchemyError:
        flash("Unable to connect to the database.","error")
        return render_template("daily_upload.html",source_type=source_type,db_status="Connection error",preview=None,projects=[])
    if request.method=="POST":
        upload=request.files.get("workbook")
        project_id=request.form.get("project_id",type=int)
        project=next((p for p in projects if p["id"]==project_id),None)
        if not upload or not upload.filename:
            flash("Choose an .xlsx or .ods workbook first.","error")
        elif not upload.filename.lower().endswith((".xlsx",".ods")):
            flash("Only .xlsx and .ods files are supported.","error")
        elif not project:
            flash("Select the project before uploading.","error")
        else:
            try:
                rows=parse_daily_workbook(upload,source_type,project["name"])
                for row in rows:
                    row["project_id"]=project["id"]
                # Keep only the latest unconfirmed preview per user/source.
                # Repeated uploads must not accumulate large parsed workbooks in RAM.
                for old_token, old_pending in list(PENDING_IMPORTS.items()):
                    if (old_pending.get("user_id") == g.user["id"]
                            and old_pending.get("source_type") == source_type):
                        PENDING_IMPORTS.pop(old_token, None)
                token=secrets.token_urlsafe(24)
                PENDING_IMPORTS[token]={"source_type":source_type,"rows":rows,
                    "filename":upload.filename[:255],"project_id":project["id"],"project_name":project["name"],"user_id":g.user["id"]}
                session[f"daily_preview_token_{source_type}"]=token
                record_label = "project-wide record(s)" if source_type == "EXTERNAL" and project["name"].strip().upper() == "ACT" else "biller record(s)"
                flash(f"Validated {len(rows)} {source_type} {record_label} for {project['name']}. Review before importing.","success")
            except Exception as exc:
                flash(str(exc),"error")
    token=session.get(f"daily_preview_token_{source_type}")
    pending=PENDING_IMPORTS.get(token) if token else None
    return render_template("daily_upload.html",source_type=source_type,db_status="Connected",
        preview=pending["rows"][:25] if pending else None,
        preview_count=len(pending["rows"]) if pending else 0,
        filename=pending["filename"] if pending else None,projects=projects,
        selected_project_id=pending["project_id"] if pending else None)


@app.post("/upload/<source_type>/confirm")
def confirm_daily_upload(source_type):
    source_type=source_type.upper()
    if source_type not in ("INTERNAL","EXTERNAL"):
        return "Not found",404
    token=session.get(f"daily_preview_token_{source_type}")
    pending=PENDING_IMPORTS.get(token) if token else None
    if not pending or pending["source_type"]!=source_type or pending.get("user_id")!=g.user["id"] or not project_is_accessible(pending.get("project_id")):
        flash("Preview expired. Please upload the workbook again.","error")
        return redirect(url_for("daily_upload",source_type=source_type))
    rows,filename=pending["rows"],pending["filename"]
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            for row in rows:
                if source_type == "EXTERNAL" and row["project"].strip().upper() == "ACT" and not row["biller_name"]:
                    conn.execute(text("""
                        INSERT INTO daily_project_accuracy
                          (project_id,source_type,site,work_date,billed_processed,audited,error_count,disputes,
                           accuracy_pct,accuracy_woc_pct,source_details,source_file)
                        VALUES (:project_id,:source_type,:site,:work_date,:billed_processed,:audited,
                           :error_count,:disputes,:accuracy_pct,:accuracy_woc_pct,CAST(:source_details AS JSONB),:source_file)
                        ON CONFLICT (project_id,source_type,work_date,site)
                        DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                          audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,disputes=EXCLUDED.disputes,
                          accuracy_pct=EXCLUDED.accuracy_pct,accuracy_woc_pct=EXCLUDED.accuracy_woc_pct,
                          source_details=EXCLUDED.source_details,source_file=EXCLUDED.source_file,imported_at=NOW()
                    """),{**row,"source_type":source_type,
                        "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                        "source_file":filename})
                    continue
                conn.execute(text("""
                    INSERT INTO daily_biller_accuracy
                      (project_id,source_type,site,work_date,biller_name,billed_processed,
                       audited,error_count,accuracy_pct,accuracy_woc_pct,source_details,source_file)
                    VALUES
                      (:project_id,:source_type,:site,:work_date,:biller_name,:billed_processed,
                       :audited,:error_count,:accuracy_pct,:accuracy_woc_pct,CAST(:source_details AS JSONB),:source_file)
                    ON CONFLICT (project_id,source_type,work_date,biller_name,site)
                    DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                      audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,
                      accuracy_pct=EXCLUDED.accuracy_pct,
                      accuracy_woc_pct=EXCLUDED.accuracy_woc_pct,
                      source_details=EXCLUDED.source_details,
                      source_file=EXCLUDED.source_file,imported_at=NOW()
                """),{**row,"source_type":source_type,
                    "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                    "source_file":filename})
            conn.execute(text("""
                INSERT INTO daily_import_history
                  (project_id,source_type,source_file,rows_read,rows_imported,status,notes)
                VALUES (:project_id,:source_type,:source_file,:rows_read,:rows_imported,'SUCCESS',
                  'Stored exact source accuracy and individual workbook columns with conflict-safe biller/date upsert')
            """),{"project_id":pending["project_id"],"source_type":source_type,"source_file":filename,
                  "rows_read":len(rows),"rows_imported":len(rows)})
        PENDING_IMPORTS.pop(token,None)
        session.pop(f"daily_preview_token_{source_type}",None)
        record_label = "project-wide" if source_type == "EXTERNAL" and pending.get("project_name","").upper() == "ACT" else "biller"
        flash(f"Successfully imported {len(rows)} {source_type} {record_label} record(s). Other billers, dates, and existing history were preserved.","success")
    except SQLAlchemyError:
        flash("Import failed. No partial changes were committed. Existing records were not deleted.","error")
    return redirect(url_for("daily_upload",source_type=source_type))


@app.get("/import-history")
def daily_import_history():
    db_status = "Connected" if engine else "Not configured"
    history = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                history = conn.execute(text("""
                    SELECT source_type, source_file, rows_read, rows_imported, status, created_at
                    FROM daily_import_history h
                    WHERE (:is_admin OR EXISTS (
                        SELECT 1 FROM user_project_assignments a
                        WHERE a.user_id=:user_id AND a.project_id=h.project_id
                    ))
                    ORDER BY created_at DESC LIMIT 100
                """), {"is_admin":g.user["role"]=="admin","user_id":g.user["id"]}).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    return render_template("import_history.html", history=history, db_status=db_status)



@app.get("/health")
def health():
    if not engine:
        return {"status": "ok", "database": "not_configured"}, 200
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"status": "ok", "database": "connected"}, 200
    except SQLAlchemyError:
        return {"status": "degraded", "database": "unavailable"}, 503




# Additional Instructions / Announcements
def ensure_notification_tables(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS announcements (
            id BIGSERIAL PRIMARY KEY, title VARCHAR(180) NOT NULL, body TEXT NOT NULL,
            priority VARCHAR(12) NOT NULL DEFAULT 'NORMAL' CHECK (priority IN ('NORMAL','IMPORTANT','URGENT')),
            audience VARCHAR(12) NOT NULL CHECK (audience IN ('ALL','PROJECT','SITE','BILLER')),
            project_id BIGINT REFERENCES projects(id), site VARCHAR(20), biller_username VARCHAR(120),
            expires_at DATE, is_archived BOOLEAN NOT NULL DEFAULT FALSE,
            created_by BIGINT REFERENCES app_users(id) ON DELETE SET NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_data BYTEA"))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_mime VARCHAR(80)"))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_name VARCHAR(255)"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS announcement_reads (
            announcement_id BIGINT NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
            user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
            read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (announcement_id,user_id)
        )
    """))
    conn.execute(text("CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(is_archived,expires_at,created_at DESC)"))


def _qc_announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND EXISTS (SELECT 1 FROM app_users author WHERE author.id=a.created_by AND author.role IN ('admin','qc','supervisor'))
    """


def _supervisor_announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND EXISTS (SELECT 1 FROM app_users author WHERE author.id=a.created_by AND author.role IN ('admin','qc','supervisor'))
      AND (a.audience='ALL' OR a.project_id IS NULL OR EXISTS (
        SELECT 1 FROM user_project_assignments up
        WHERE up.user_id=:uid AND up.project_id=a.project_id
      ))
    """


def _announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND (
        a.audience='ALL'
        OR (a.audience='BILLER' AND lower(a.biller_username)=lower(:username) AND (a.project_id IS NULL OR EXISTS (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)) AND (a.site IS NULL OR a.site=:site))
        OR (a.audience='SITE' AND a.site=:site AND
            (a.project_id IS NULL OR EXISTS (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)))
        OR (a.audience='PROJECT' AND EXISTS
            (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)
            AND (a.site IS NULL OR a.site=:site))
      )
    """


@app.context_processor
def notification_context():
    user=getattr(g,"user",None)
    unread_notifications=0
    if user and user["role"] in ("biller","qc","supervisor") and engine:
        try:
            with engine.begin() as conn:
                ensure_auth_tables(conn)
                ensure_notification_tables(conn)
                visibility=(_announcement_visible_sql() if user["role"]=="biller" else _supervisor_announcement_visible_sql() if user["role"]=="supervisor" else _qc_announcement_visible_sql())
                params={"uid":user["id"]}
                if user["role"]=="biller":
                    params.update({"username":user["biller_username"],"site":user["assigned_site"]})
                unread_notifications=conn.execute(text("""
                    SELECT COUNT(*) FROM announcements a
                    WHERE """ + visibility + """
                    AND NOT EXISTS (SELECT 1 FROM announcement_reads r
                                    WHERE r.announcement_id=a.id AND r.user_id=:uid)
                """),params).scalar_one()
        except SQLAlchemyError:
            unread_notifications=0
    return {"unread_notifications":unread_notifications}


def _announcement_attachment():
    upload=request.files.get("attachment")
    if not upload or not upload.filename:
        return None
    filename=os.path.basename(upload.filename).replace("\x00","").strip()
    raw=upload.read()
    if not raw:
        return None
    if len(raw)>5*1024*1024:
        raise ValueError("Image attachment must be 5 MB or smaller.")
    signatures={
        "image/png": raw.startswith(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg": raw.startswith(b"\xff\xd8\xff"),
        "image/gif": raw.startswith((b"GIF87a",b"GIF89a")),
        "image/webp": len(raw)>=12 and raw[:4]==b"RIFF" and raw[8:12]==b"WEBP",
    }
    mime=(upload.mimetype or "").lower()
    if mime not in signatures or not signatures[mime]:
        raise ValueError("Attach a valid PNG, JPG, GIF, or WEBP image.")
    return {"attachment_data":raw,"attachment_mime":mime,"attachment_name":filename[:255]}


def _announcement_values():
    title=(request.form.get("title") or "").strip()
    body=(request.form.get("body") or "").strip()
    priority=(request.form.get("priority") or "NORMAL").upper()
    audience=(request.form.get("audience") or "PROJECT").upper()
    project_id=request.form.get("project_id",type=int)
    site=(request.form.get("site") or "").strip() or None
    biller_username=(request.form.get("biller_username") or "").strip() or None
    raw_expiry=(request.form.get("expires_at") or "").strip()
    try:
        expires_at=date.fromisoformat(raw_expiry) if raw_expiry else None
    except ValueError:
        raise ValueError("Invalid expiration date.")
    if not title or len(title)>180 or not body:
        raise ValueError("Enter an announcement title and instruction.")
    if priority not in ("NORMAL","IMPORTANT","URGENT") or audience not in ("ALL","PROJECT","SITE","BILLER"):
        raise ValueError("Invalid priority or audience.")
    if audience=="ALL" and g.user["role"] not in ("admin","supervisor"):
        raise ValueError("Only Admin or Supervisor can post to all roles.")
    if audience in ("PROJECT","SITE") and not project_id:
        raise ValueError("Select a project for this audience.")
    if audience=="BILLER" and not biller_username:
        raise ValueError("Enter the exact imported biller USERNAME.")
    if site not in (None,"Leyte","Manila"):
        raise ValueError("Select a valid site.")
    if g.user["role"] in ("qc","supervisor") and audience!="ALL":
        allowed={int(p["id"]) for p in get_accessible_projects(g.user)}
        if audience in ("PROJECT","SITE","BILLER") and (not project_id or project_id not in allowed):
            raise ValueError("You can only post to your assigned project. Select your assigned project.")
    return {"title":title,"body":body,"priority":priority,"audience":audience,
            "project_id":project_id if audience!="ALL" else None,"site":site,
            "biller_username":biller_username if audience=="BILLER" else None,
            "expires_at":expires_at}


@app.route("/announcements",methods=["GET","POST"])
@staff_required
def announcements():
    if request.method=="POST":
        try:
            values=_announcement_values()
            attachment=_announcement_attachment()
            with engine.begin() as conn:
                ensure_notification_tables(conn)
                conn.execute(text("""INSERT INTO announcements
                  (title,body,priority,audience,project_id,site,biller_username,expires_at,created_by,
                   attachment_data,attachment_mime,attachment_name)
                  VALUES(:title,:body,:priority,:audience,:project_id,:site,:biller_username,:expires_at,:created_by,
                   :attachment_data,:attachment_mime,:attachment_name)"""),
                  {**values,**(attachment or {"attachment_data":None,"attachment_mime":None,"attachment_name":None}),
                   "created_by":g.user["id"]})
            flash("Announcement posted successfully.","success")
            return redirect(url_for("announcements"))
        except ValueError as exc:
            flash(str(exc),"error")
    with engine.begin() as conn:
        ensure_notification_tables(conn)
    return render_template("announcements.html",projects=get_accessible_projects(g.user),db_status="Connected")


@app.get("/announcement-history")
@admin_required
def admin_announcement_history():
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        rows=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name,u.role author_role
          FROM announcements a LEFT JOIN projects p ON p.id=a.project_id
          LEFT JOIN app_users u ON u.id=a.created_by
          WHERE u.role IN ('admin','qc','supervisor')
          ORDER BY a.is_archived,a.created_at DESC LIMIT 500""")).mappings().all()
    return render_template("admin_announcement_history.html",announcements=rows,db_status="Connected")


@app.route("/announcements/<int:announcement_id>/edit",methods=["GET","POST"])
@staff_required
def edit_announcement(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        item=conn.execute(text("""SELECT * FROM announcements WHERE id=:id AND
          (:admin OR created_by=:uid OR project_id IN (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
          {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]}).mappings().first()
    if not item: abort(404)
    if request.method=="POST":
        try:
            values=_announcement_values()
            attachment=_announcement_attachment()
            with engine.begin() as conn:
                if attachment:
                    conn.execute(text("""UPDATE announcements SET title=:title,body=:body,priority=:priority,
                      audience=:audience,project_id=:project_id,site=:site,biller_username=:biller_username,
                      expires_at=:expires_at,attachment_data=:attachment_data,attachment_mime=:attachment_mime,
                      attachment_name=:attachment_name,updated_at=NOW() WHERE id=:id"""),
                      {**values,**attachment,"id":announcement_id})
                else:
                    conn.execute(text("""UPDATE announcements SET title=:title,body=:body,priority=:priority,
                      audience=:audience,project_id=:project_id,site=:site,biller_username=:biller_username,
                      expires_at=:expires_at,updated_at=NOW() WHERE id=:id"""),{**values,"id":announcement_id})
            flash("Announcement updated.","success")
            return redirect(url_for("announcements"))
        except ValueError as exc:
            flash(str(exc),"error")
    return render_template("announcement_form.html",item=item,projects=get_accessible_projects(g.user),db_status="Connected")


@app.post("/announcements/<int:announcement_id>/archive")
@staff_required
def archive_announcement(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        result=conn.execute(text("""UPDATE announcements SET is_archived=TRUE,updated_at=NOW()
          WHERE id=:id AND (:admin OR created_by=:uid OR project_id IN
            (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
          {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]})
        if not result.rowcount: abort(404)
    flash("Announcement archived. Read history is preserved.","success")
    return redirect(url_for("announcements"))


@app.get("/notifications")
def my_notifications():
    if g.user["role"] not in ("biller","qc","supervisor"): abort(403)
    visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
    params={"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        rows=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name,
          (r.read_at IS NOT NULL) is_read FROM announcements a
          LEFT JOIN projects p ON p.id=a.project_id LEFT JOIN app_users u ON u.id=a.created_by
          LEFT JOIN announcement_reads r ON r.announcement_id=a.id AND r.user_id=:uid
          WHERE """ + visibility + """ ORDER BY a.created_at DESC"""),params).mappings().all()
    return render_template("my_notifications.html",notifications=rows,db_status="Connected")


@app.get("/notifications/<int:announcement_id>")
def notification_detail(announcement_id):
    if g.user["role"] not in ("biller","qc","supervisor"): abort(403)
    visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
    params={"id":announcement_id,"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        item=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name
          FROM announcements a LEFT JOIN projects p ON p.id=a.project_id
          LEFT JOIN app_users u ON u.id=a.created_by
          WHERE a.id=:id AND """ + visibility),params).mappings().first()
        if not item: abort(404)
        conn.execute(text("""INSERT INTO announcement_reads(announcement_id,user_id)
          VALUES(:aid,:uid) ON CONFLICT(announcement_id,user_id) DO NOTHING"""),
          {"aid":announcement_id,"uid":g.user["id"]})
    return render_template("notification_detail.html",item=item,db_status="Connected")


@app.get("/announcements/<int:announcement_id>/attachment")
def announcement_attachment(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        if g.user["role"] in ("biller","qc","supervisor"):
            visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
            params={"id":announcement_id,"uid":g.user["id"]}
            if g.user["role"]=="biller":
                params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
            row=conn.execute(text("""SELECT a.attachment_data,a.attachment_mime,a.attachment_name
              FROM announcements a WHERE a.id=:id AND """ + visibility),params).mappings().first()
        else:
            row=conn.execute(text("""SELECT a.attachment_data,a.attachment_mime,a.attachment_name
              FROM announcements a WHERE a.id=:id AND
              (:admin OR a.created_by=:uid OR a.project_id IN
                (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
              {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]}).mappings().first()
    if not row or not row["attachment_data"]: abort(404)
    return send_file(BytesIO(bytes(row["attachment_data"])),mimetype=row["attachment_mime"],
                     download_name=row["attachment_name"] or "announcement-image",as_attachment=False,
                     max_age=300)


@app.post("/notifications/<int:announcement_id>/read")
def mark_notification_read(announcement_id):
    if g.user["role"] not in ("biller","qc","supervisor"): abort(403)
    visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
    params={"id":announcement_id,"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        visible=conn.execute(text("SELECT a.id FROM announcements a WHERE a.id=:id AND " + visibility),
          params).scalar_one_or_none()
        if not visible: abort(404)
        conn.execute(text("""INSERT INTO announcement_reads(announcement_id,user_id) VALUES(:aid,:uid)
          ON CONFLICT(announcement_id,user_id) DO NOTHING"""),{"aid":announcement_id,"uid":g.user["id"]})
    return redirect(url_for("my_notifications"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)
 THEN (source_details->>'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC*audited END)/NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND (source_details->>'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?
    if g.user["role"] == "biller":
        year = request.args.get("year", datetime.now().year, type=int)
        assigned_projects = get_accessible_projects(g.user)
        project_dashboards = []
        month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        totals = {"billed": 0.0, "audited": 0.0, "errors": 0.0, "disputes": 0.0}
        if engine:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                for project in assigned_projects:
                    rows = conn.execute(text("""
                        SELECT EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                          SUM(billed_processed) FILTER (WHERE source_type='EXTERNAL') AS external_billed,
                          SUM(billed_processed) FILTER (WHERE source_type='INTERNAL') AS internal_billed,
                          SUM(audited) FILTER (WHERE source_type='EXTERNAL') AS audited,
                          SUM(error_count) FILTER (WHERE source_type='EXTERNAL') AS errors,
                          SUM(accuracy_pct * audited) FILTER (WHERE source_type='INTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='INTERNAL' AND accuracy_pct IS NOT NULL),0) AS internal_accuracy,
                          SUM(accuracy_pct * audited) FILTER (WHERE source_type='EXTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_pct IS NOT NULL),0) AS external_accuracy_wc,
                          SUM(accuracy_woc_pct * audited) FILTER (WHERE source_type='EXTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL),0) AS external_accuracy_woc,
                          SUM(CASE WHEN source_type='EXTERNAL' AND
                            (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                            THEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC * audited ELSE 0 END) /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND
                            (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'),0)
                            AS external_projected_woc,
                          COALESCE(SUM((
                            SELECT SUM(CASE
                              WHEN jsonb_typeof(kv.value)='number' THEN (kv.value #>> '{}')::NUMERIC
                              WHEN jsonb_typeof(kv.value)='string' AND btrim(kv.value #>> '{}') ~ '^[0-9]+([.][0-9]+)?$'
                                THEN btrim(kv.value #>> '{}')::NUMERIC
                              ELSE 0 END)
                            FROM jsonb_each(d.source_details) kv
                            WHERE regexp_replace(lower(kv.key),'[^a-z0-9]','','g')='disputewoc'
                          )) FILTER (WHERE source_type='EXTERNAL'),0) AS disputes
                        FROM daily_biller_accuracy d
                        WHERE project_id=:project_id
                          AND site=:site
                          AND lower(btrim(biller_name))=lower(btrim(:biller_username))
                          AND EXTRACT(YEAR FROM work_date)=:year
                        GROUP BY EXTRACT(MONTH FROM work_date)
                        ORDER BY report_month
                    """), {
                        "project_id": project["id"], "site": g.user["assigned_site"],
                        "biller_username": g.user["biller_username"], "year": year
                    }).mappings().all()
                    by_month = {int(r["report_month"]): dict(r) for r in rows}
                    # ACT External workbooks are project-wide (no biller USER column).
                    # Share those External accuracy values with ACT billers without
                    # attributing project-wide volume or errors to an individual.
                    if project["name"].strip().upper() == "ACT":
                        project_external = conn.execute(text("""
                            SELECT EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                              SUM(accuracy_pct * audited) / NULLIF(SUM(audited) FILTER (WHERE accuracy_pct IS NOT NULL),0) AS external_accuracy_wc,
                              SUM(accuracy_woc_pct * audited) / NULLIF(SUM(audited) FILTER (WHERE accuracy_woc_pct IS NOT NULL),0) AS external_accuracy_woc,
                              SUM(CASE WHEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                                THEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC * audited ELSE 0 END) /
                                NULLIF(SUM(audited) FILTER (WHERE (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'),0)
                                AS external_projected_woc
                            FROM daily_project_accuracy
                            WHERE project_id=:project_id AND site=:site AND source_type='EXTERNAL'
                              AND EXTRACT(YEAR FROM work_date)=:year
                            GROUP BY EXTRACT(MONTH FROM work_date)
                        """), {"project_id":project["id"],"site":g.user["assigned_site"],"year":year}).mappings().all()
                        for project_row in project_external:
                            target = by_month.setdefault(int(project_row["report_month"]), {"report_month":int(project_row["report_month"])})
                            if target.get("external_accuracy_wc") is None:
                                target["external_accuracy_wc"] = project_row["external_accuracy_wc"]
                            if target.get("external_accuracy_woc") is None:
                                target["external_accuracy_woc"] = project_row["external_accuracy_woc"]
                            if target.get("external_projected_woc") is None:
                                target["external_projected_woc"] = project_row["external_projected_woc"]
                    monthly = []
                    for month in range(1, 13):
                        r = by_month.get(month, {})
                        billed = r.get("external_billed")
                        if billed is None:
                            billed = r.get("internal_billed")
                        monthly.append({
                            "month": month_labels[month-1],
                            "billed": float(billed) if billed is not None else None,
                            "audited": float(r["audited"]) if r.get("audited") is not None else None,
                            "errors": float(r["errors"]) if r.get("errors") is not None else None,
                            "disputes": float(r["disputes"]) if r.get("disputes") is not None else None,
                            "internal": float(r["internal_accuracy"]) if r.get("internal_accuracy") is not None else None,
                            "external_wc": float(r["external_accuracy_wc"]) if r.get("external_accuracy_wc") is not None else None,
                            "external_woc": float(r["external_accuracy_woc"]) if r.get("external_accuracy_woc") is not None else None,
                            "external_projected_woc": float(r["external_projected_woc"]) if r.get("external_projected_woc") is not None else None,
                        })
                    def total(key):
                        return sum(r[key] or 0 for r in monthly)
                    project_totals = {"billed":total("billed"),"audited":total("audited"),
                                      "errors":total("errors"),"disputes":total("disputes")}
                    for key in totals:
                        totals[key] += project_totals[key]
                    def latest(key):
                        available = [r[key] for r in monthly if r[key] is not None]
                        return available[-1] if available else None
                    latest_internal, latest_wc, latest_woc = latest("internal"), latest("external_wc"), latest("external_woc")
                    below = []
                    if latest_internal is not None and latest_internal < 97:
                        below.append({"label":"Internal Accuracy","value":latest_internal,"target":97})
                    if latest_wc is not None and latest_wc < 95:
                        below.append({"label":"External Accuracy · WC","value":latest_wc,"target":95})
                    if latest_woc is not None and latest_woc < 95:
                        below.append({"label":"External Accuracy · WOC","value":latest_woc,"target":95})
                    series_defs = [("Internal Accuracy","internal","#2f9b72"),
                                   ("External Accuracy · WC","external_wc","#4568e8"),
                                   ("External Accuracy · WOC","external_woc","#8064d9")]
                    trend_series = []
                    for label, key, color in series_defs:
                        points = []
                        for idx, row in enumerate(monthly):
                            value = row[key]
                            if value is not None:
                                x = 48 + idx * 58
                                y = 204 - ((max(80, min(100, value))-80)*7.2)
                                points.append(f"{x:.1f},{y:.1f}")
                        if points:
                            trend_series.append({"label":label,"color":color,"points":" ".join(points)})
                    project_dashboards.append({
                        "name":project["name"],"monthly":monthly,"totals":project_totals,
                        "latest_internal":latest_internal,"latest_wc":latest_wc,"latest_woc":latest_woc,
                        "below":below,"trend_series":trend_series,"has_data":bool(rows) or bool(by_month)
                    })
        return render_template("biller_dashboard.html",year=year,month_labels=month_labels,
            assigned_projects=assigned_projects,project_dashboards=project_dashboards,
            totals=totals,site=g.user["assigned_site"],db_status="Connected")

    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    selected_rows = []
    project_summaries = []
    comparison_rows = []
    below_target = []
    trend_series = []
    month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    def number(value):
        return float(value) if value is not None else 0.0

    def latest_value(month_rows, key):
        available = [r for r in month_rows if r.get(key) is not None]
        if not available:
            return None
        latest = max(available, key=lambda r: int(r["report_month"]))
        return number(latest[key])

    def make_summary(project, month_rows, selected_site):
        external_wc = latest_value(month_rows, "external_accuracy_wc")
        external_woc = latest_value(month_rows, "external_accuracy_woc")
        external_projected_woc = latest_value(month_rows, "external_projected_woc")
        internal = latest_value(month_rows, "internal_accuracy")
        external_target = 95.0  # SAIA External WC and WOC target
        internal_target = 97.0
        return {
            "project_id": project["id"],
            "project": project["name"],
            "site": selected_site or "All Sites",
            "billed": sum(number(r["billed_processed"]) for r in month_rows),
            "audited": sum(number(r["audited"]) for r in month_rows),
            "errors": sum(number(r["error_count"]) for r in month_rows),
            "disputes": sum(number(r["disputes"]) for r in month_rows),
            "external_wc": external_wc,
            "external_woc": external_woc,
            "external_projected_woc": external_projected_woc,
            "internal": internal,
            "external_target": external_target,
            "internal_target": internal_target,
            "external_below": external_wc is not None and external_wc < external_target,
            "woc_below": external_woc is not None and external_woc < external_target,
            "projected_woc_below": external_projected_woc is not None and external_projected_woc < external_target,
            "internal_below": internal is not None and internal < internal_target,
            "has_data": bool(month_rows),
        }

    # Cache monthly rows for this request. The dashboard previously queried
    # the same project/site repeatedly for summaries, totals, and chart data.
    monthly_rows_cache = {}

    def monthly_rows_for(pid, selected_site):
        cache_key = (int(pid), selected_site)
        if cache_key not in monthly_rows_cache:
            monthly_rows_cache[cache_key] = get_monthly_rows(pid, year, selected_site)
        return monthly_rows_cache[cache_key]

    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_accessible_projects()
            project_id = resolve_project_selection(projects, project_id)
            if project_id is not None and not project_is_accessible(project_id):
                abort(403)
            selected_project = next((p for p in projects if p["id"] == project_id), None)
            if selected_project:
                selected_rows = monthly_rows_for(project_id, site)
                if site is None:
                    for site_name in ("Leyte", "Manila"):
                        site_rows = monthly_rows_for(project_id, site_name)
                        comparison_rows.append(make_summary(selected_project, site_rows, site_name))
                else:
                    comparison_rows.append(make_summary(selected_project, selected_rows, site))
            else:
                for project in projects:
                    project_rows = monthly_rows_for(project["id"], site)
                    project_summaries.append(make_summary(project, project_rows, site))
                comparison_rows = project_summaries

            # Dashboard totals are volume totals only. Accuracy percentages are never
            # averaged across different projects.
            total_rows = [selected_rows] if selected_project else [
                monthly_rows_for(p["id"], site) for p in projects
            ]
            totals = {
                "billed": sum(number(r["billed_processed"]) for group in total_rows for r in group),
                "audited": sum(number(r["audited"]) for group in total_rows for r in group),
                "errors": sum(number(r["error_count"]) for group in total_rows for r in group),
                "disputes": sum(number(r["disputes"]) for group in total_rows for r in group),
            }

            # Keep the existing per-project trend lines and add monthly hover markers.
            # Each marker tooltip reports all three source metrics for that project/month.
            palette = ["#4568e8", "#8064d9", "#2d9eb5", "#d18a35", "#2f9b72", "#c65b78"]
            if selected_project:
                chart_rows = selected_rows
                definitions = [
                    ("External Accuracy - WC", "external_accuracy_wc", palette[0]),
                    ("External Accuracy - WOC", "external_accuracy_woc", palette[1]),
                    ("External Accuracy - Projected WOC", "external_projected_woc", palette[3]),
                    ("Internal Accuracy", "internal_accuracy", palette[2]),
                ]
                for label, key, color in definitions:
                    values = {int(r["report_month"]): number(r[key]) for r in chart_rows if r.get(key) is not None}
                    points, markers = [], []
                    for month_num, value in sorted(values.items()):
                        x = 58 + (month_num - 1) * 59
                        y = 210 - ((max(80, min(100, value)) - 80) * 8)
                        points.append(f"{x:.1f},{y:.1f}")
                        month_row = next((r for r in chart_rows if int(r["report_month"]) == month_num), {})
                        tooltip_values = [
                            ("Internal Accuracy", month_row.get("internal_accuracy")),
                            ("External Accuracy - WC", month_row.get("external_accuracy_wc")),
                            ("External Accuracy - WOC", month_row.get("external_accuracy_woc")),
                            ("External Accuracy - Projected WOC", month_row.get("external_projected_woc")),
                        ]
                        tooltip = [f"{month_labels[month_num-1]}"]
                        tooltip.extend(f"{name}: {float(v):.2f}%" if v is not None else f"{name}: No data"
                                       for name, v in tooltip_values)
                        markers.append({"x": f"{x:.1f}", "y": f"{y:.1f}", "value": f"{value:.2f}", "title": " | ".join(tooltip)})
                    if points:
                        trend_series.append({"label": label, "color": color, "points": " ".join(points), "markers": markers})
            else:
                for index, project in enumerate(projects):
                    chart_rows = monthly_rows_for(project["id"], site)
                    values = {int(r["report_month"]): number(r["external_accuracy_woc"])
                              for r in chart_rows if r.get("external_accuracy_woc") is not None}
                    points, markers = [], []
                    for month_num, value in sorted(values.items()):
                        x = 58 + (month_num - 1) * 59
                        y = 210 - ((max(80, min(100, value)) - 80) * 8)
                        points.append(f"{x:.1f},{y:.1f}")
                        month_row = next((r for r in chart_rows if int(r["report_month"]) == month_num), {})
                        tooltip_values = [
                            ("Internal Accuracy", month_row.get("internal_accuracy")),
                            ("External Accuracy - WC", month_row.get("external_accuracy_wc")),
                            ("External Accuracy - WOC", month_row.get("external_accuracy_woc")),
                            ("External Accuracy - Projected WOC", month_row.get("external_projected_woc")),
                        ]
                        tooltip = [f"{month_labels[month_num-1]}"]
                        tooltip.extend(f"{name}: {float(v):.2f}%" if v is not None else f"{name}: No data"
                                       for name, v in tooltip_values)
                        markers.append({"x": f"{x:.1f}", "y": f"{y:.1f}", "value": f"{value:.2f}", "title": " | ".join(tooltip)})
                    if points:
                        trend_series.append({
                            "label": project["name"], "color": palette[index % len(palette)],
                            "points": " ".join(points), "markers": markers,
                        })

            for summary in comparison_rows:
                if not summary["has_data"]:
                    continue
                for metric, value, target in (
                    ("External Accuracy - WC", summary["external_wc"], summary["external_target"]),
                    ("External Accuracy - WOC", summary["external_woc"], summary["external_target"]),
                    ("External Accuracy - Projected WOC", summary["external_projected_woc"], summary["external_target"]),
                    ("Internal Accuracy", summary["internal"], summary["internal_target"]),
                ):
                    if value is not None and value < target:
                        below_target.append({
                            "project": summary["project"],
                            "site": summary["site"],
                            "metric": metric,
                            "value": value,
                            "target": target,
                        })
        except SQLAlchemyError:
            db_status = "Connection error"
            totals = {"billed": 0, "audited": 0, "errors": 0, "disputes": 0}
    else:
        totals = {"billed": 0, "audited": 0, "errors": 0, "disputes": 0}

    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "dashboard.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        selected_rows=selected_rows,
        totals=totals,
        comparison_rows=comparison_rows,
        below_target=below_target,
        trend_series=trend_series,
        month_labels=month_labels,
        db_status=db_status,
    )

@app.get("/running-accuracy")
def running_accuracy():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_accessible_projects()
            project_id = resolve_project_selection(projects, project_id)
            if project_id is not None and not project_is_accessible(project_id):
                abort(403)
            rows = get_monthly_rows(project_id, year, site)
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "running_accuracy.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        db_status=db_status,
    )

 


def build_monthly_report_data(project_id, site, year, month):
    if not engine or not project_is_accessible(project_id):
        abort(403)
    with engine.begin() as conn:
        ensure_daily_table(conn)
        records = conn.execute(text("""
            SELECT source_type, work_date, biller_name, billed_processed, audited,
                   error_count, accuracy_pct, accuracy_woc_pct, source_details
            FROM daily_biller_accuracy
            WHERE project_id=:project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site=CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date)=:year
              AND EXTRACT(MONTH FROM work_date)=:month
            UNION ALL
            SELECT source_type, work_date, NULL::VARCHAR AS biller_name, billed_processed, audited,
                   error_count, accuracy_pct, accuracy_woc_pct, source_details
            FROM daily_project_accuracy
            WHERE project_id=:project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site=CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date)=:year
              AND EXTRACT(MONTH FROM work_date)=:month
            ORDER BY work_date, source_type, biller_name
        """), {"project_id":project_id,"site":site,"year":year,"month":month}).mappings().all()
    daily = {}
    field_errors = {}
    totals = {
        "billed_processed":0.0,"external_audited":0.0,"external_errors":0.0,
        "internal_audited":0.0,"internal_errors":0.0,
    }
    weighted = {"internal":[0.0,0.0],"external_wc":[0.0,0.0],"external_woc":[0.0,0.0]}
    excluded = {
        "BILLER DISPLAY NAME","SITE","BILLER CLASSIFICATION","_ACT_FIELD_COLUMNS","FIELDS","ERROR CATEGORY",
        "ROOT CAUSE","DATE","USER","NAME","BILLS PROCESSED","AUDITED","ERROR",
        "ACCURACY","PER AUDITED ACCURACY","PER AUDITED ACCURACY - WOC",
    }
    for rec in records:
        day = rec["work_date"]
        row = daily.setdefault(day, {
            "date":day,"billed_processed":None,"external_audited":None,"external_errors":None,
            "_external_billed_processed":None,"_internal_billed_processed":None,
            "internal_audited":None,"internal_errors":None,
            "internal_accuracy":None,"external_wc":None,"external_woc":None,
            "_internal":[0.0,0.0],"_external_wc":[0.0,0.0],"_external_woc":[0.0,0.0],
        })
        source = rec["source_type"]
        audited = float(rec["audited"] or 0)
        error_count = float(rec["error_count"] or 0)
        if source == "EXTERNAL":
            for key, val in (("billed_processed",rec["billed_processed"]),("external_audited",rec["audited"]),("external_errors",rec["error_count"])):
                if val is not None:
                    row[key] = (row[key] or 0.0) + float(val)
                    if key != "billed_processed":
                        totals[key] += float(val)
            if rec["billed_processed"] is not None:
                row["_external_billed_processed"] = (row["_external_billed_processed"] or 0.0) + float(rec["billed_processed"])
            if rec["accuracy_pct"] is not None and audited > 0:
                row["_external_wc"][0] += float(rec["accuracy_pct"])*audited
                row["_external_wc"][1] += audited
                weighted["external_wc"][0] += float(rec["accuracy_pct"])*audited
                weighted["external_wc"][1] += audited
            if rec["accuracy_woc_pct"] is not None and audited > 0:
                row["_external_woc"][0] += float(rec["accuracy_woc_pct"])*audited
                row["_external_woc"][1] += audited
                weighted["external_woc"][0] += float(rec["accuracy_woc_pct"])*audited
                weighted["external_woc"][1] += audited
            details = rec["source_details"] or {}
            # ACT stores its individual field-error columns from Excel column S onward.
            # The parser records those headers explicitly because source_details is JSON
            # and no longer retains the original worksheet column positions.
            act_field_columns = set(details.get("_ACT_FIELD_COLUMNS", []))
            for key, value in details.items():
                normalized = str(key).strip().upper()
                if normalized == "_ACT_FIELD_COLUMNS":
                    continue
                if act_field_columns:
                    if key not in act_field_columns:
                        continue
                elif not normalized.startswith("ZB"):
                    continue
                if normalized in excluded or not re.search(r"[A-Z]", normalized):
                    continue
                try:
                    number = float(str(value).replace(",","").strip())
                    # Only positive numeric values represent field errors.
                    # Zero, blanks, text, and negative values are not counted.
                    if number <= 0:
                        continue
                except (TypeError,ValueError):
                    continue
                field_errors[key] = field_errors.get(key,0.0) + number
        elif source == "INTERNAL":
            if rec["billed_processed"] is not None:
                row["_internal_billed_processed"] = (row["_internal_billed_processed"] or 0.0) + float(rec["billed_processed"])
            for key, val in (("internal_audited",rec["audited"]),("internal_errors",rec["error_count"])):
                if val is not None:
                    row[key] = (row[key] or 0.0) + float(val)
                    totals[key] += float(val)
            if rec["accuracy_pct"] is not None and audited > 0:
                row["_internal"][0] += float(rec["accuracy_pct"])*audited
                row["_internal"][1] += audited
                weighted["internal"][0] += float(rec["accuracy_pct"])*audited
                weighted["internal"][1] += audited
    def pct(pair):
        return pair[0]/pair[1] if pair[1] else None
    daily_rows=[]
    for day,row in sorted(daily.items()):
        # Prefer External billed-processed totals; use Internal only when External
        # has no billed-processed value for that date.
        external_billed = row.pop("_external_billed_processed")
        internal_billed = row.pop("_internal_billed_processed")
        row["billed_processed"] = external_billed if external_billed is not None else internal_billed
        if row["billed_processed"] is not None:
            totals["billed_processed"] += row["billed_processed"]
        row["internal_accuracy"]=pct(row.pop("_internal"))
        row["external_wc"]=pct(row.pop("_external_wc"))
        row["external_woc"]=pct(row.pop("_external_woc"))
        daily_rows.append(row)
    project = next((p for p in get_accessible_projects() if int(p["id"])==int(project_id)),None)
    return {
        "project":project["name"] if project else "Project",
        "site":site or "All Sites","year":year,"month":month,
        "daily_rows":daily_rows,"totals":totals,"field_errors":sorted(field_errors.items(),key=lambda x:(-x[1],x[0].lower())),
        "internal_accuracy":pct(weighted["internal"]),
        "external_wc":pct(weighted["external_wc"]),
        "external_woc":pct(weighted["external_woc"]),
    }


@app.get("/monthly-reports")
def monthly_reports():
    current_year=datetime.now().year
    year=request.args.get("year",current_year,type=int)
    month=request.args.get("month",datetime.now().month,type=int)
    project_id=request.args.get("project_id",type=int)
    site=request.args.get("site") or None
    if site not in (None,"Leyte","Manila"): site=None
    projects=get_accessible_projects()
    project_id=resolve_project_selection(projects, project_id)
    if project_id is not None and not project_is_accessible(project_id): abort(403)
    report=None
    db_status="Not configured"
    if engine:
        try:
            with engine.connect() as conn: conn.execute(text("SELECT 1"))
            db_status="Connected"
            if project_id is not None:
                report=build_monthly_report_data(project_id,site,year,month)
        except SQLAlchemyError:
            db_status="Connection error"
    return render_template("monthly_reports.html",projects=projects,project_id=project_id,site=site,
        year=year,month=month,sites=["Leyte","Manila"],report=report,db_status=db_status,
        year_options=list(range(current_year-3,current_year+2)),
        month_options=[{"number":i,"name":date(2000,i,1).strftime("%B")} for i in range(1,13)])


@app.get("/monthly-reports/export/<format>")
def monthly_reports_export(format):
    if format not in ("xlsx","pdf"): abort(404)
    project_id=request.args.get("project_id",type=int)
    year=request.args.get("year",type=int)
    month=request.args.get("month",type=int)
    site=request.args.get("site") or None
    if site not in (None,"Leyte","Manila"): site=None
    if not project_id or not year or not month or month not in range(1,13):
        abort(400)
    report=build_monthly_report_data(project_id,site,year,month)
    filename=f"Monthly_Report_{re.sub(r'[^A-Za-z0-9_-]+','_',report['project'])}_{year}_{month:02d}"
    if format=="xlsx":
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
        wb=Workbook()
        ws=wb.active; ws.title="Monthly Summary"
        ws.append(["MONTHLY PERFORMANCE REPORT"])
        ws.append(["Project",report["project"],"Site",report["site"],"Period",f"{date(year,month,1).strftime('%B')} {year}"])
        ws.append([])
        ws.append(["Metric","Value"])
        for label,key in [
            ("Bills Processed","billed_processed"),("External Audited","external_audited"),
            ("External Errors","external_errors"),("Internal Audited","internal_audited"),
            ("Internal Errors","internal_errors"),("Internal Accuracy","internal_accuracy"),
            ("External Accuracy - WC","external_wc"),("External Accuracy - WOC","external_woc")]:
            value=report["totals"].get(key) if key in report["totals"] else report.get(key)
            ws.append([label, value if value is not None else ""])
        ws.append([])
        ws.append(["DAILY BREAKDOWN"])
        headers=["Date","Bills Processed (External / Internal fallback)","Audited (External)","Errors (External)",
                 "Audited (Internal)","Errors (Internal)","Internal Accuracy","External WC","External WOC"]
        ws.append(headers)
        for r in report["daily_rows"]:
            ws.append([r["date"],r["billed_processed"],r["external_audited"],r["external_errors"],
                r["internal_audited"],r["internal_errors"],r["internal_accuracy"],r["external_wc"],r["external_woc"]])
        field=wb.create_sheet("External Field Errors")
        field.append(["Field","Error Count"])
        for name,count in report["field_errors"]: field.append([name,count])
        for sheet in wb.worksheets:
            sheet.freeze_panes="A5" if sheet==ws else "A2"
            sheet.auto_filter.ref=sheet.dimensions
            for cell in sheet[1]:
                cell.font=Font(bold=True,color="FFFFFF")
                cell.fill=PatternFill("solid",fgColor="17365D")
            for col in sheet.columns:
                width=min(34,max(12,max(len(str(c.value or "")) for c in col)+2))
                sheet.column_dimensions[get_column_letter(col[0].column)].width=width
            for row_cells in sheet.iter_rows():
                for cell in row_cells:
                    cell.alignment=Alignment(vertical="center")
        for row in ws.iter_rows(min_row=5):
            if row[0].value in ("Internal Accuracy","External Accuracy - WC","External Accuracy - WOC") and isinstance(row[1].value,(int,float)):
                row[1].number_format='0.00"%"'
        output=BytesIO(); wb.save(output); output.seek(0)
        from flask import send_file
        return send_file(output,as_attachment=True,download_name=filename+".xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import landscape, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    output=BytesIO()
    doc=SimpleDocTemplate(output,pagesize=landscape(A4),rightMargin=12*mm,leftMargin=12*mm,topMargin=12*mm,bottomMargin=12*mm)
    styles=getSampleStyleSheet()
    story=[Paragraph("Monthly Performance Report",styles["Title"]),
           Paragraph(f"{report['project']} · {report['site']} · {date(year,month,1).strftime('%B %Y')}",styles["Normal"]),Spacer(1,8)]
    def fmt(v): return f"{float(v):,.2f}%" if v is not None else "—"
    summary_data=[["Metric","Value"],
        ["Bills Processed",f"{report['totals']['billed_processed']:,.0f}"],
        ["External Audited",f"{report['totals']['external_audited']:,.0f}"],
        ["External Errors",f"{report['totals']['external_errors']:,.0f}"],
        ["Internal Audited",f"{report['totals']['internal_audited']:,.0f}"],
        ["Internal Errors",f"{report['totals']['internal_errors']:,.0f}"],
        ["Internal Accuracy",fmt(report["internal_accuracy"])],
        ["External Accuracy - WC",fmt(report["external_wc"])],
        ["External Accuracy - WOC",fmt(report["external_woc"])]]
    summary=Table(summary_data,colWidths=[65*mm,35*mm])
    summary.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#17365D")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.HexColor("#d8e0ea")),("PADDING",(0,0),(-1,-1),5)]))
    story.extend([summary,Spacer(1,10),Paragraph("Daily Breakdown",styles["Heading2"])])
    daily_data=[["Date","Bills Proc. (Ext./Int.)","Ext. Audited","Ext. Errors","Int. Audited","Int. Errors","Internal","Ext. WC","Ext. WOC"]]
    for r in report["daily_rows"]:
        daily_data.append([r["date"].strftime("%b %d"),f"{r['billed_processed'] or 0:,.0f}",f"{r['external_audited'] or 0:,.0f}",
            f"{r['external_errors'] or 0:,.0f}",f"{r['internal_audited'] or 0:,.0f}",f"{r['internal_errors'] or 0:,.0f}",
            fmt(r["internal_accuracy"]),fmt(r["external_wc"]),fmt(r["external_woc"])])
    daily=Table(daily_data,repeatRows=1)
    daily.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#eaf0f7")),("GRID",(0,0),(-1,-1),.25,colors.HexColor("#d8e0ea")),("FONTSIZE",(0,0),(-1,-1),7),("PADDING",(0,0),(-1,-1),4)]))
    story.extend([daily,Spacer(1,10),Paragraph("External Field Error Counts",styles["Heading2"])])
    fields=[["Field","Error Count"]]+[[name,f"{count:,.0f}"] for name,count in report["field_errors"]]
    ft=Table(fields,repeatRows=1,colWidths=[110*mm,35*mm])
    ft.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#eaf0f7")),("GRID",(0,0),(-1,-1),.25,colors.HexColor("#d8e0ea")),("PADDING",(0,0),(-1,-1),4)]))
    story.append(ft); doc.build(story); output.seek(0)
    from flask import send_file
    return send_file(output,as_attachment=True,download_name=filename+".pdf",mimetype="application/pdf")


@app.get("/accuracy-trends")
def accuracy_trends():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status, projects = "Not configured", []
    monthly, summaries, insights = {}, [], []
    month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    palette = ["#2463eb", "#8064d9", "#0f9f91", "#d18a35", "#c65353", "#2d9eb5"]
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                project_ids = [int(p["id"]) for p in projects]
                if project_ids:
                    records = conn.execute(text("""
                        SELECT project_id, source_type,
                               EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                               SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN accuracy_pct * audited ELSE 0 END)
                                 / NULLIF(SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END), 0) AS accuracy,
                               SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END) AS accuracy_weight,
                               SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN accuracy_woc_pct * audited ELSE 0 END)
                                 / NULLIF(SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END), 0) AS accuracy_woc,
                               SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END) AS accuracy_woc_weight
                        FROM daily_biller_accuracy
                        WHERE project_id = ANY(:project_ids)
                          AND (:project_id IS NULL OR project_id = :project_id)
                          AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
                          AND EXTRACT(YEAR FROM work_date) = :year
                        GROUP BY project_id, source_type, EXTRACT(MONTH FROM work_date)
                        ORDER BY project_id, source_type, report_month
                    """), {"project_ids":project_ids,"project_id":project_id,"site":site,"year":year}).mappings().all()
                    for rec in records:
                        pid, month, source = int(rec["project_id"]), int(rec["report_month"]), rec["source_type"]
                        monthly.setdefault(pid, {}).setdefault(month, {})[source] = {
                            "accuracy": float(rec["accuracy"]) if rec["accuracy"] is not None else None,
                            "weight": float(rec["accuracy_weight"] or 0),
                            "accuracy_woc": float(rec["accuracy_woc"]) if rec["accuracy_woc"] is not None else None,
                            "accuracy_woc_weight": float(rec["accuracy_woc_weight"] or 0),
                        }
                    chosen = [p for p in projects if project_id is None or int(p["id"]) == project_id]
                    for project in chosen:
                        pid = int(project["id"])
                        pmonths = monthly.get(pid, {})
                        sums = {"internal":[0.0,0.0],"external_wc":[0.0,0.0],"external_woc":[0.0,0.0]}
                        month_rows = []
                        for m in range(1,13):
                            data = pmonths.get(m,{})
                            internal, external = data.get("INTERNAL",{}), data.get("EXTERNAL",{})
                            iv, ev, ew = internal.get("accuracy"), external.get("accuracy"), external.get("accuracy_woc")
                            for key,value,weight in (
                                ("internal",iv,internal.get("weight",0)),
                                ("external_wc",ev,external.get("weight",0)),
                                ("external_woc",ew,external.get("accuracy_woc_weight",0)),
                            ):
                                if value is not None:
                                    sums[key][0] += value * weight
                                    sums[key][1] += weight
                            if data:
                                month_rows.append({
                                    "month_name":month_labels[m-1],"internal":iv,"external_wc":ev,"external_woc":ew,
                                    "internal_status":"ON TARGET" if iv is not None and iv >= 97 else ("BELOW TARGET" if iv is not None else "NO DATA"),
                                    "external_status":"ON TARGET" if ev is not None and ev >= 95 else ("BELOW TARGET" if ev is not None else "NO DATA"),
                                })
                        avg = lambda pair: pair[0]/pair[1] if pair[1] else None
                        summaries.append({"project_id":pid,"project":project["name"],"internal":avg(sums["internal"]),
                                          "external_wc":avg(sums["external_wc"]),"external_woc":avg(sums["external_woc"]),
                                          "month_rows":month_rows})
                        for label,key,source,metric,target in (
                            ("Internal","internal","INTERNAL","accuracy",97.0),
                            ("External WC","external_wc","EXTERNAL","accuracy",95.0),
                            ("External WOC","external_woc","EXTERNAL","accuracy_woc",95.0),
                        ):
                            vals=[]
                            for m in range(1,13):
                                v=pmonths.get(m,{}).get(source,{}).get(metric)
                                if v is not None: vals.append((m,v))
                            if len(vals)>=2:
                                pm,pv=vals[-2]; lm,lv=vals[-1]; delta=lv-pv
                                insights.append({"project":project["name"],"metric":label,"previous_month":month_labels[pm-1],
                                    "latest_month":month_labels[lm-1],"latest":lv,"delta":delta,
                                    "direction":"Improved" if delta>0.00005 else ("Declined" if delta < -0.00005 else "Unchanged")})
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    selected_summary = next((s for s in summaries if s["project_id"] == project_id), None)
    def series_for(source, metric, series_color=None):
        output=[]
        chosen=[p for p in projects if project_id is None or int(p["id"]) == project_id]
        for idx,project in enumerate(chosen):
            points=[]
            markers=[]
            month_values=[]
            available_values=[]
            for m in range(1,13):
                value=monthly.get(int(project["id"]),{}).get(m,{}).get(source,{}).get(metric)
                month_values.append({"month":month_labels[m-1],"value":float(value) if value is not None else None})
                if value is not None:
                    available_values.append(float(value))
                    x=65+(m-1)*60
                    y=270-(max(70,min(100,value))-70)*(200/30)
                    points.append(f"{x:.1f},{y:.1f}")
                    markers.append({"x":f"{x:.1f}","y":f"{y:.1f}","value":f"{value:.2f}","month":month_labels[m-1]})
            if points:
                output.append({"label":project["name"],"color":series_color or palette[idx%len(palette)],
                               "points":" ".join(points),"markers":markers,"months":month_values,
                               "latest":available_values[-1] if available_values else None})
        return output
    return render_template("accuracy_trends.html",year=year,project_id=project_id,site=site,sites=["Leyte","Manila"],
        projects=projects,selected_project=selected_project,selected_summary=selected_summary,summaries=summaries,
        insights=insights,month_labels=month_labels,internal_series=series_for("INTERNAL","accuracy"),
        external_wc_series=series_for("EXTERNAL","accuracy","#2463eb"),external_woc_series=series_for("EXTERNAL","accuracy_woc","#0f9f91"),
        db_status=db_status,year_options=list(range(current_year-2,current_year+2)))

@app.get("/biller-classification")
def biller_classification():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    source_type = (request.args.get("source_type") or "EXTERNAL").upper()
    if source_type not in ("EXTERNAL", "INTERNAL"):
        source_type = "EXTERNAL"
    if site not in (None, "Leyte", "Manila"):
        site = None

    db_status = "Not configured"
    projects, monthly_averages = [], {}
    classification_names = ["Seasoned", "Intermediate", "Trainees"]
    months = [
        {"number": 1, "name": "Jan"}, {"number": 2, "name": "Feb"},
        {"number": 3, "name": "Mar"}, {"number": 4, "name": "Apr"},
        {"number": 5, "name": "May"}, {"number": 6, "name": "Jun"},
        {"number": 7, "name": "Jul"}, {"number": 8, "name": "Aug"},
        {"number": 9, "name": "Sep"}, {"number": 10, "name": "Oct"},
        {"number": 11, "name": "Nov"}, {"number": 12, "name": "Dec"},
    ]
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                project_ids = [int(p["id"]) for p in projects]
                if project_ids:
                    result = conn.execute(text("""
                        WITH external_classification AS (
                            SELECT DISTINCT ON (
                                d.project_id, COALESCE(d.site, ''),
                                EXTRACT(MONTH FROM d.work_date)::INTEGER,
                                lower(d.biller_name)
                            )
                                d.project_id, d.site,
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                lower(d.biller_name) AS biller_key,
                                CASE
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) = 'seasoned' THEN 'Seasoned'
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) = 'intermediate' THEN 'Intermediate'
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) IN ('trainee', 'trainees') THEN 'Trainees'
                                    ELSE NULL
                                END AS classification
                            FROM daily_biller_accuracy d
                            WHERE d.source_type = 'EXTERNAL'
                              AND d.project_id = ANY(:project_ids)
                              AND (:project_id IS NULL OR d.project_id = :project_id)
                              AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                            ORDER BY d.project_id, COALESCE(d.site, ''),
                                EXTRACT(MONTH FROM d.work_date)::INTEGER,
                                lower(d.biller_name), d.work_date DESC, d.imported_at DESC
                        ),
                        selected_accuracy AS (
                            SELECT
                                d.project_id, d.site,
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                lower(d.biller_name) AS biller_key,
                                d.accuracy_pct
                            FROM daily_biller_accuracy d
                            WHERE d.source_type = :source_type
                              AND d.project_id = ANY(:project_ids)
                              AND (:project_id IS NULL OR d.project_id = :project_id)
                              AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                              AND d.accuracy_pct IS NOT NULL
                        )
                        SELECT c.classification, a.report_month,
                               AVG(a.accuracy_pct) AS average_accuracy
                        FROM selected_accuracy a
                        JOIN external_classification c
                          ON c.project_id = a.project_id
                         AND COALESCE(c.site, '') = COALESCE(a.site, '')
                         AND c.report_month = a.report_month
                         AND c.biller_key = a.biller_key
                        WHERE c.classification IS NOT NULL
                        GROUP BY c.classification, a.report_month
                        ORDER BY c.classification, a.report_month
                    """), {
                        "project_ids": project_ids,
                        "project_id": project_id,
                        "site": site,
                        "year": year,
                        "source_type": source_type,
                    }).mappings().all()
                    for row in result:
                        monthly_averages.setdefault(row["classification"], {})[
                            int(row["report_month"])
                        ] = float(row["average_accuracy"]) if row["average_accuracy"] is not None else None
        except SQLAlchemyError:
            db_status = "Connection error"

    classification_rows = [
        {"name": name, "values": monthly_averages.get(name, {})}
        for name in classification_names
    ]
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "biller_classification.html",
        projects=projects,
        project_id=project_id,
        selected_project=selected_project,
        site=site,
        sites=["Leyte", "Manila"],
        source_type=source_type,
        year=year,
        year_options=list(range(current_year - 2, current_year + 2)),
        months=months,
        classification_rows=classification_rows,
        db_status=db_status,
    )


@app.get("/accuracy-per-field")
def accuracy_per_field():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                if project_id is not None:
                    # Derive the field list from the individual ZB/ZC columns
                    # actually present in imported EXTERNAL source_details.
                    # SAIA's field accuracy uses the project's audited denominator;
                    # other projects retain counts only until their own formula is confirmed.
                    rows = conn.execute(
                        text("""
                            WITH monthly_audited AS (
                                SELECT
                                    EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                                    SUM(audited) AS audited_total
                                FROM daily_biller_accuracy
                                WHERE project_id = :project_id
                                  AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
                                  AND source_type = 'EXTERNAL'
                                  AND EXTRACT(YEAR FROM work_date) = :year
                                GROUP BY EXTRACT(MONTH FROM work_date)
                            ),
                            monthly_field_errors AS (
                                SELECT
                                    EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                    kv.key AS field_name,
                                    SUM(
                                        CASE
                                            WHEN jsonb_typeof(kv.value) = 'number'
                                                THEN (kv.value #>> '{}')::NUMERIC
                                            WHEN jsonb_typeof(kv.value) = 'string'
                                                 AND (kv.value #>> '{}') ~ '^[0-9]+([.][0-9]+)?$'
                                                THEN (kv.value #>> '{}')::NUMERIC
                                            ELSE 0
                                        END
                                    ) AS error_count
                                FROM daily_biller_accuracy d
                                CROSS JOIN LATERAL jsonb_each(d.source_details) AS kv(key, value)
                                WHERE d.project_id = :project_id
                                  AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                                  AND d.source_type = 'EXTERNAL'
                                  AND EXTRACT(YEAR FROM d.work_date) = :year
                                  AND regexp_replace(lower(kv.key), '[^a-z0-9]', '', 'g') ~ '^(zb|zc)[0-9]+'
                                GROUP BY EXTRACT(MONTH FROM d.work_date), kv.key
                            )
                            SELECT
                                f.report_month,
                                f.field_name,
                                f.error_count,
                                a.audited_total,
                                CASE
                                    WHEN :is_saia AND a.audited_total > 0
                                        THEN ((a.audited_total - f.error_count) / a.audited_total) * 100
                                    ELSE NULL
                                END AS field_accuracy
                            FROM monthly_field_errors f
                            LEFT JOIN monthly_audited a
                              ON a.report_month = f.report_month
                            ORDER BY f.field_name, f.report_month
                        """),
                        {
                            "project_id": project_id,
                            "year": year,
                            "site": site,
                            "is_saia": bool(next(
                                (str(p["name"]).strip().upper() == "SAIA" for p in projects if p["id"] == project_id),
                                False
                            )),
                        },
                    ).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    field_names = sorted({r["field_name"] for r in rows})
    return render_template(
        "accuracy_per_field.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        field_names=field_names,
        db_status=db_status,
    )

# Daily source imports are stored independently for INTERNAL and EXTERNAL.
# This additive table does not alter or delete existing monthly/history tables.
def ensure_daily_table(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            billed_processed NUMERIC(14,2) NOT NULL,
            audited NUMERIC(14,2) NOT NULL,
            error_count NUMERIC(14,2) NOT NULL,
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date)
        )
    """))
    # New per-biller table is additive: existing daily_accuracy rows remain intact.
    # Monthly reporting prefers biller-level rows for a date, falling back to legacy rows
    # only when that source/date has no biller-level imports.
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_biller_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            biller_name VARCHAR(120) NOT NULL,
            billed_processed NUMERIC(14,2),
            audited NUMERIC(14,2),
            error_count NUMERIC(14,2),
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date, biller_name)
        )
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ADD COLUMN IF NOT EXISTS source_details JSONB NOT NULL DEFAULT '{}'::jsonb
    """))
    conn.execute(text("""
        ALTER TABLE daily_accuracy ADD COLUMN IF NOT EXISTS site VARCHAR(20)
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy ADD COLUMN IF NOT EXISTS site VARCHAR(20)
    """))
    # Backfill from workbook SITE metadata only; records without a source value remain NULL.
    conn.execute(text("""
        UPDATE daily_biller_accuracy
        SET site = CASE
            WHEN lower(btrim(source_details ->> 'SITE')) IN ('leyte','manila')
                THEN initcap(lower(btrim(source_details ->> 'SITE')))
            ELSE site
        END
        WHERE site IS NULL AND source_details ? 'SITE'
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        DROP CONSTRAINT IF EXISTS daily_biller_accuracy_project_id_source_type_work_date_biller_name_key
    """))
    conn.execute(text("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_daily_biller_accuracy_site
        ON daily_biller_accuracy(project_id, source_type, work_date, biller_name, site)
    """))
    conn.execute(text("""
        ALTER TABLE daily_accuracy
        DROP CONSTRAINT IF EXISTS daily_accuracy_project_id_source_type_work_date_key
    """))
    conn.execute(text("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_daily_accuracy_site
        ON daily_accuracy(project_id, source_type, work_date, site)
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ADD COLUMN IF NOT EXISTS accuracy_pct NUMERIC(9,4),
        ADD COLUMN IF NOT EXISTS accuracy_woc_pct NUMERIC(9,4),
        ADD COLUMN IF NOT EXISTS source_details JSONB NOT NULL DEFAULT '{}'::jsonb
    """))
    # Blank source values are valid: preserve the row and store NULL, never calculate a substitute.
    # Relaxing NOT NULL is additive and preserves every existing imported record.
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ALTER COLUMN billed_processed DROP NOT NULL,
        ALTER COLUMN audited DROP NOT NULL,
        ALTER COLUMN error_count DROP NOT NULL
    """))
    # Project-wide ACT External rows are stored separately from individual biller rows.
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_project_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            site VARCHAR(20) NOT NULL,
            billed_processed NUMERIC(14,2),
            audited NUMERIC(14,2),
            error_count NUMERIC(14,2),
            disputes NUMERIC(14,2),
            accuracy_pct NUMERIC(9,4),
            accuracy_woc_pct NUMERIC(9,4),
            source_details JSONB NOT NULL DEFAULT '{}'::jsonb,
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date, site)
        )
    """))
    conn.execute(text("ALTER TABLE daily_project_accuracy ADD COLUMN IF NOT EXISTS disputes NUMERIC(14,2)"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_import_history (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            source_file VARCHAR(255) NOT NULL,
            rows_read INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            status VARCHAR(20) NOT NULL,
            notes TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("ALTER TABLE daily_import_history ADD COLUMN IF NOT EXISTS project_id BIGINT REFERENCES projects(id)"))


HEADER_ALIASES = {}

INTERNAL_DETAIL_EXCLUSIONS = {
    "date", "name", "user", "billsprocessed", "audited", "error", "accuracy",
}
EXTERNAL_DETAIL_EXCLUSIONS = {
    "fields", "errorcategory", "rootcause", "date", "name", "user",
    "billsprocessed", "audited", "error", "perauditedaccuracy",
    "perauditedaccuracywoc",
}


def normalized_header(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").strip().lower())


def parse_work_date(value):
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (int, float)):
        from openpyxl.utils.datetime import from_excel
        return from_excel(value).date().isoformat()
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Missing DATE")
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%m/%d/%y", "%d/%m/%Y", "%d-%b-%Y", "%b %d, %Y"):
        try:
            return datetime.strptime(raw, fmt).date().isoformat()
        except ValueError:
            continue
    raise ValueError(f"Unrecognized DATE: {raw}")


def parse_number(value, label, non_numeric_as_blank=False):
    if value is None or str(value).strip() == "":
        return None
    try:
        number = float(str(value).replace(",", "").replace("%", "").strip())
    except (TypeError, ValueError):
        if non_numeric_as_blank:
            return None
        raise ValueError(f"{label} must be numeric")
    if number < 0:
        raise ValueError(f"{label} cannot be negative")
    # Source zeroes represent blank/unreported values in imported workbooks.
    return None if number == 0 else number


def is_zero_import_value(value):
    """True for numeric zero values (including numeric strings and 0%)."""
    if value is None or isinstance(value, bool):
        return False
    try:
        return float(str(value).replace(",", "").replace("%", "").strip()) == 0
    except (TypeError, ValueError):
        return False


def read_ods_stream(raw):
    """Read every ODS worksheet so imports can locate the actual data sheet."""
    table_ns = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}"
    office_ns = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
    text_ns = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"
    cell_tags = {table_ns + "table-cell", table_ns + "covered-table-cell"}
    try:
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            root = ET.fromstring(archive.read("content.xml"))
    except (zipfile.BadZipFile, KeyError, ET.ParseError, ValueError) as exc:
        raise ValueError(f"Unable to read ODS workbook: {exc}")

    sheets = []
    spreadsheet = root.find(office_ns + "body")
    spreadsheet = spreadsheet.find(office_ns + "spreadsheet") if spreadsheet is not None else None
    if spreadsheet is None:
        raise ValueError("Workbook has no worksheets or data")

    for table in spreadsheet.findall(table_ns + "table"):
        sheet_name = table.get(table_ns + "name", f"Sheet {len(sheets) + 1}")
        table_rows = []
        for row in table.findall(table_ns + "table-row"):
            values = []
            for cell in list(row):
                if cell.tag not in cell_tags:
                    continue
                repeat = int(cell.get(table_ns + "number-columns-repeated", "1") or "1")
                repeat = max(1, min(repeat, 1000))
                value_type = cell.get(office_ns + "value-type", "")
                value = cell.get(office_ns + "value")
                if value_type in ("float", "currency", "percentage") and value is not None:
                    try:
                        number = float(value)
                        value = int(number) if number.is_integer() else number
                    except ValueError:
                        pass
                elif value_type == "boolean":
                    value = cell.get(office_ns + "boolean-value") == "true"
                elif value_type == "date":
                    value = cell.get(office_ns + "date-value") or value
                elif value_type in ("string", "") or value is None:
                    paragraphs = ["".join(p.itertext()) for p in cell.iter(text_ns + "p")]
                    text_value = "\n".join(paragraphs).strip()
                    value = text_value if text_value else value
                values.extend([value] * repeat)
            row_repeat = int(row.get(table_ns + "number-rows-repeated", "1") or "1")
            table_rows.extend([values] * max(1, min(row_repeat, 1000)))
        sheets.append((sheet_name, table_rows))
    if not sheets:
        raise ValueError("Workbook has no worksheets or data")
    return sheets


def read_workbook_rows(file_storage, source_type=None, selected_project=None):
    filename = (file_storage.filename or "").lower()
    raw = file_storage.read()
    tables = []
    if filename.endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(BytesIO(raw), read_only=True, data_only=True)
        if not wb.worksheets:
            raise ValueError("Workbook has no worksheets")
        for ws in wb.worksheets:
            tables.append((ws.title, list(ws.iter_rows(values_only=True))))
        wb.close()
    elif filename.endswith(".ods"):
        tables.extend(read_ods_stream(raw))
    else:
        raise ValueError("Only .xlsx and .ods files are supported.")

    project_wide_act = (
        str(source_type or "").upper() == "EXTERNAL"
        and normalized_header(selected_project) == "act"
    )

    def header_score(row):
        found = {normalized_header(value) for value in row if value is not None}
        required = {"date", "billsprocessed", "audited", "error", "site"}
        if str(source_type or "").upper() == "INTERNAL":
            required.add("accuracy")
            biller_present = "user" in found or "name" in found
            return len(required.intersection(found)) + int(biller_present), len(required) + 1
        if project_wide_act:
            required.update({"perauditedaccuracy", "perauditedaccuracywoc"})
            return len(required.intersection(found)), len(required)
        required.update({"perauditedaccuracy", "perauditedaccuracywoc"})
        biller_present = "user" in found or "name" in found
        return len(required.intersection(found)) + int(biller_present), len(required) + 1

    # Workbooks may have a cover/instructions sheet or title rows above the
    # actual column headings. Locate the worksheet and row containing the
    # expected import headers instead of assuming the active sheet's first row.
    best = None
    for sheet_name, table_rows in tables:
        for row_index, candidate in enumerate(table_rows[:30]):
            score, maximum = header_score(candidate or [])
            if best is None or score > best["score"]:
                best = {
                    "score": score,
                    "maximum": maximum,
                    "sheet": sheet_name,
                    "rows": table_rows,
                    "header_index": row_index,
                }
            if score == maximum:
                break

    if best and best["score"] >= min(4, best["maximum"]):
        header_index = best["header_index"]
        headers = best["rows"][header_index]
        rows = best["rows"][header_index + 1:]
    else:
        # Preserve the existing validation message when no recognizable
        # header row is present.
        headers, rows = tables[0][1][0], tables[0][1][1:]

    if not headers:
        raise ValueError("The workbook does not contain a recognizable header row. Check the selected worksheet.")
    return list(headers), rows

def parse_daily_workbook(file_storage, source_type, selected_project):
    headers, data_rows = read_workbook_rows(file_storage, source_type, selected_project)
    positions = {}
    for i, heading in enumerate(headers):
        key = normalized_header(heading)
        if key and key not in positions:
            positions[key] = i

    def find(*names):
        for name in names:
            if normalized_header(name) in positions:
                return positions[normalized_header(name)]
        return None

    date_i, billed_i, audited_i, error_i = (
        find("DATE"), find("BILLS PROCESSED"), find("AUDITED"), find("ERROR")
    )
    site_i = find("SITE")
    dispute_i = find("DISPUTE - WOC", "DISPUTE WOC")
    user_i, name_i = find("USER"), find("NAME")
    biller_i = user_i if user_i is not None else name_i
    project_wide_act = source_type == "EXTERNAL" and normalized_header(selected_project) == "act"
    if source_type == "INTERNAL":
        accuracy_i = find("ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "ACCURACY": accuracy_i}
        excluded = INTERNAL_DETAIL_EXCLUSIONS
    else:
        accuracy_i = find("PER AUDITED ACCURACY")
        accuracy_woc_i = find("PER AUDITED ACCURACY - WOC")
        required = {"DATE": date_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i,
                    "PER AUDITED ACCURACY": accuracy_i,
                    "PER AUDITED ACCURACY - WOC": accuracy_woc_i}
        if not project_wide_act:
            required["USER or NAME"] = biller_i
        excluded = EXTERNAL_DETAIL_EXCLUSIONS
    if site_i is None:
        required["SITE"] = None
    missing = [k for k,v in required.items() if v is None]
    if missing:
        raise ValueError(f"{source_type} workbook is missing required column(s): "+", ".join(missing))

    def value_at(row, idx):
        return row[idx] if idx is not None and idx < len(row) else None

    parsed, errors = [], []
    for row_no,row in enumerate(data_rows,start=2):
        if not row or all(v is None or str(v).strip()=="" for v in row):
            continue
        try:
            biller = str(value_at(row,biller_i) or "").strip() if biller_i is not None else ""
            if not project_wide_act and not biller:
                continue
            display_name = str(value_at(row,name_i) or "").strip() if name_i is not None else biller
            site_value = str(value_at(row, site_i) or "").strip()
            if site_value.casefold() not in ("leyte", "manila"):
                raise ValueError(f"SITE must be Leyte or Manila (found: {site_value or 'blank'})")
            site_value = "Leyte" if site_value.casefold() == "leyte" else "Manila"
            details={}
            if display_name:
                details["Biller Display Name"] = display_name
            details["SITE"] = site_value
            classification_value = str(value_at(row, find("BILLER CLASSIFICATION")) or "").strip() if source_type == "EXTERNAL" else None
            if project_wide_act:
                # ACT field-error columns begin at Excel column S (1-based).
                details["_ACT_FIELD_COLUMNS"] = [
                    str(heading).strip()[:120]
                    for idx, heading in enumerate(headers)
                    if idx >= 18 and str(heading or "").strip()
                ]
            for idx,heading in enumerate(headers):
                key=normalized_header(heading)
                if not key or key in excluded or idx>=len(row):
                    continue
                v=row[idx]
                if v is None or str(v).strip()=="" or is_zero_import_value(v):
                    continue
                if isinstance(v,(datetime,date)):
                    v=v.isoformat()
                elif not isinstance(v,(str,int,float,bool)):
                    v=str(v)
                details[str(heading).strip()[:120]]=v
            if source_type == "EXTERNAL":
                details["BILLER CLASSIFICATION"] = classification_value
            accuracy=parse_number(value_at(row,accuracy_i),"Source Accuracy")
            accuracy_woc = None
            if source_type == "EXTERNAL":
                accuracy_woc = parse_number(value_at(row,accuracy_woc_i),"Source Accuracy - WOC")
            if accuracy is not None and accuracy>100:
                raise ValueError("Source Accuracy cannot exceed 100")
            if accuracy_woc is not None and accuracy_woc>100:
                raise ValueError("Source Accuracy - WOC cannot exceed 100")
            parsed.append({
                "biller_name":(biller[:120] if biller else None),"display_name":display_name[:120],
                "project":selected_project,"site":site_value,"work_date":parse_work_date(value_at(row,date_i)),
                "billed_processed":parse_number(
                    value_at(row,billed_i),"BILLS PROCESSED",non_numeric_as_blank=True
                ),
                "audited":parse_number(
                    value_at(row,audited_i),"AUDITED",non_numeric_as_blank=True
                ),
                "error_count":parse_number(value_at(row,error_i),"ERROR"),
                "disputes":parse_number(value_at(row,dispute_i),"DISPUTE - WOC") if source_type == "EXTERNAL" else None,
                "accuracy_pct":accuracy,"accuracy_woc_pct":accuracy_woc,
                "source_details":details,"row_number":row_no,
            })
        except (ValueError,IndexError) as exc:
            errors.append(f"Row {row_no}: {exc}")
    if not parsed and not errors:
        raise ValueError("No biller data rows found below the headers")
    if errors:
        raise ValueError(" | ".join(errors[:10]))
    if len(parsed)>10000:
        raise ValueError("Maximum 10,000 biller rows per upload")
    return parsed


@app.route("/upload/<source_type>", methods=["GET", "POST"])
def daily_upload(source_type):
    source_type=source_type.upper()
    if source_type not in ("INTERNAL","EXTERNAL"):
        return "Not found",404
    if not engine:
        flash("Database is not configured.","error")
        return render_template("daily_upload.html",source_type=source_type,db_status="Not configured",preview=None,projects=[])
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            projects=get_accessible_projects()
    except SQLAlchemyError:
        flash("Unable to connect to the database.","error")
        return render_template("daily_upload.html",source_type=source_type,db_status="Connection error",preview=None,projects=[])
    if request.method=="POST":
        upload=request.files.get("workbook")
        project_id=request.form.get("project_id",type=int)
        project=next((p for p in projects if p["id"]==project_id),None)
        if not upload or not upload.filename:
            flash("Choose an .xlsx or .ods workbook first.","error")
        elif not upload.filename.lower().endswith((".xlsx",".ods")):
            flash("Only .xlsx and .ods files are supported.","error")
        elif not project:
            flash("Select the project before uploading.","error")
        else:
            try:
                rows=parse_daily_workbook(upload,source_type,project["name"])
                for row in rows:
                    row["project_id"]=project["id"]
                # Keep only the latest unconfirmed preview per user/source.
                # Repeated uploads must not accumulate large parsed workbooks in RAM.
                for old_token, old_pending in list(PENDING_IMPORTS.items()):
                    if (old_pending.get("user_id") == g.user["id"]
                            and old_pending.get("source_type") == source_type):
                        PENDING_IMPORTS.pop(old_token, None)
                token=secrets.token_urlsafe(24)
                PENDING_IMPORTS[token]={"source_type":source_type,"rows":rows,
                    "filename":upload.filename[:255],"project_id":project["id"],"project_name":project["name"],"user_id":g.user["id"]}
                session[f"daily_preview_token_{source_type}"]=token
                record_label = "project-wide record(s)" if source_type == "EXTERNAL" and project["name"].strip().upper() == "ACT" else "biller record(s)"
                flash(f"Validated {len(rows)} {source_type} {record_label} for {project['name']}. Review before importing.","success")
            except Exception as exc:
                flash(str(exc),"error")
    token=session.get(f"daily_preview_token_{source_type}")
    pending=PENDING_IMPORTS.get(token) if token else None
    return render_template("daily_upload.html",source_type=source_type,db_status="Connected",
        preview=pending["rows"][:25] if pending else None,
        preview_count=len(pending["rows"]) if pending else 0,
        filename=pending["filename"] if pending else None,projects=projects,
        selected_project_id=pending["project_id"] if pending else None)


@app.post("/upload/<source_type>/confirm")
def confirm_daily_upload(source_type):
    source_type=source_type.upper()
    if source_type not in ("INTERNAL","EXTERNAL"):
        return "Not found",404
    token=session.get(f"daily_preview_token_{source_type}")
    pending=PENDING_IMPORTS.get(token) if token else None
    if not pending or pending["source_type"]!=source_type or pending.get("user_id")!=g.user["id"] or not project_is_accessible(pending.get("project_id")):
        flash("Preview expired. Please upload the workbook again.","error")
        return redirect(url_for("daily_upload",source_type=source_type))
    rows,filename=pending["rows"],pending["filename"]
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            for row in rows:
                if source_type == "EXTERNAL" and row["project"].strip().upper() == "ACT" and not row["biller_name"]:
                    conn.execute(text("""
                        INSERT INTO daily_project_accuracy
                          (project_id,source_type,site,work_date,billed_processed,audited,error_count,disputes,
                           accuracy_pct,accuracy_woc_pct,source_details,source_file)
                        VALUES (:project_id,:source_type,:site,:work_date,:billed_processed,:audited,
                           :error_count,:disputes,:accuracy_pct,:accuracy_woc_pct,CAST(:source_details AS JSONB),:source_file)
                        ON CONFLICT (project_id,source_type,work_date,site)
                        DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                          audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,disputes=EXCLUDED.disputes,
                          accuracy_pct=EXCLUDED.accuracy_pct,accuracy_woc_pct=EXCLUDED.accuracy_woc_pct,
                          source_details=EXCLUDED.source_details,source_file=EXCLUDED.source_file,imported_at=NOW()
                    """),{**row,"source_type":source_type,
                        "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                        "source_file":filename})
                    continue
                conn.execute(text("""
                    INSERT INTO daily_biller_accuracy
                      (project_id,source_type,site,work_date,biller_name,billed_processed,
                       audited,error_count,accuracy_pct,accuracy_woc_pct,source_details,source_file)
                    VALUES
                      (:project_id,:source_type,:site,:work_date,:biller_name,:billed_processed,
                       :audited,:error_count,:accuracy_pct,:accuracy_woc_pct,CAST(:source_details AS JSONB),:source_file)
                    ON CONFLICT (project_id,source_type,work_date,biller_name,site)
                    DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                      audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,
                      accuracy_pct=EXCLUDED.accuracy_pct,
                      accuracy_woc_pct=EXCLUDED.accuracy_woc_pct,
                      source_details=EXCLUDED.source_details,
                      source_file=EXCLUDED.source_file,imported_at=NOW()
                """),{**row,"source_type":source_type,
                    "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                    "source_file":filename})
            conn.execute(text("""
                INSERT INTO daily_import_history
                  (project_id,source_type,source_file,rows_read,rows_imported,status,notes)
                VALUES (:project_id,:source_type,:source_file,:rows_read,:rows_imported,'SUCCESS',
                  'Stored exact source accuracy and individual workbook columns with conflict-safe biller/date upsert')
            """),{"project_id":pending["project_id"],"source_type":source_type,"source_file":filename,
                  "rows_read":len(rows),"rows_imported":len(rows)})
        PENDING_IMPORTS.pop(token,None)
        session.pop(f"daily_preview_token_{source_type}",None)
        record_label = "project-wide" if source_type == "EXTERNAL" and pending.get("project_name","").upper() == "ACT" else "biller"
        flash(f"Successfully imported {len(rows)} {source_type} {record_label} record(s). Other billers, dates, and existing history were preserved.","success")
    except SQLAlchemyError:
        flash("Import failed. No partial changes were committed. Existing records were not deleted.","error")
    return redirect(url_for("daily_upload",source_type=source_type))


@app.get("/import-history")
def daily_import_history():
    db_status = "Connected" if engine else "Not configured"
    history = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                history = conn.execute(text("""
                    SELECT source_type, source_file, rows_read, rows_imported, status, created_at
                    FROM daily_import_history h
                    WHERE (:is_admin OR EXISTS (
                        SELECT 1 FROM user_project_assignments a
                        WHERE a.user_id=:user_id AND a.project_id=h.project_id
                    ))
                    ORDER BY created_at DESC LIMIT 100
                """), {"is_admin":g.user["role"]=="admin","user_id":g.user["id"]}).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    return render_template("import_history.html", history=history, db_status=db_status)



@app.get("/health")
def health():
    if not engine:
        return {"status": "ok", "database": "not_configured"}, 200
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"status": "ok", "database": "connected"}, 200
    except SQLAlchemyError:
        return {"status": "degraded", "database": "unavailable"}, 503




# Additional Instructions / Announcements
def ensure_notification_tables(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS announcements (
            id BIGSERIAL PRIMARY KEY, title VARCHAR(180) NOT NULL, body TEXT NOT NULL,
            priority VARCHAR(12) NOT NULL DEFAULT 'NORMAL' CHECK (priority IN ('NORMAL','IMPORTANT','URGENT')),
            audience VARCHAR(12) NOT NULL CHECK (audience IN ('ALL','PROJECT','SITE','BILLER')),
            project_id BIGINT REFERENCES projects(id), site VARCHAR(20), biller_username VARCHAR(120),
            expires_at DATE, is_archived BOOLEAN NOT NULL DEFAULT FALSE,
            created_by BIGINT REFERENCES app_users(id) ON DELETE SET NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_data BYTEA"))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_mime VARCHAR(80)"))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_name VARCHAR(255)"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS announcement_reads (
            announcement_id BIGINT NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
            user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
            read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (announcement_id,user_id)
        )
    """))
    conn.execute(text("CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(is_archived,expires_at,created_at DESC)"))


def _qc_announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND EXISTS (SELECT 1 FROM app_users author WHERE author.id=a.created_by AND author.role IN ('admin','qc'))
    """


def _supervisor_announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND EXISTS (SELECT 1 FROM app_users author WHERE author.id=a.created_by AND author.role IN ('admin','qc'))
      AND (a.project_id IS NULL OR EXISTS (
        SELECT 1 FROM user_project_assignments up
        WHERE up.user_id=:uid AND up.project_id=a.project_id
      ))
    """


def _announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND (
        a.audience='ALL'
        OR (a.audience='BILLER' AND lower(a.biller_username)=lower(:username) AND (a.project_id IS NULL OR EXISTS (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)) AND (a.site IS NULL OR a.site=:site))
        OR (a.audience='SITE' AND a.site=:site AND
            (a.project_id IS NULL OR EXISTS (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)))
        OR (a.audience='PROJECT' AND EXISTS
            (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)
            AND (a.site IS NULL OR a.site=:site))
      )
    """


@app.context_processor
def notification_context():
    user=getattr(g,"user",None)
    unread_notifications=0
    if user and user["role"] in ("biller","qc","supervisor") and engine:
        try:
            with engine.begin() as conn:
                ensure_auth_tables(conn)
                ensure_notification_tables(conn)
                visibility=(_announcement_visible_sql() if user["role"]=="biller" else _supervisor_announcement_visible_sql() if user["role"]=="supervisor" else _qc_announcement_visible_sql())
                params={"uid":user["id"]}
                if user["role"]=="biller":
                    params.update({"username":user["biller_username"],"site":user["assigned_site"]})
                unread_notifications=conn.execute(text("""
                    SELECT COUNT(*) FROM announcements a
                    WHERE """ + visibility + """
                    AND NOT EXISTS (SELECT 1 FROM announcement_reads r
                                    WHERE r.announcement_id=a.id AND r.user_id=:uid)
                """),params).scalar_one()
        except SQLAlchemyError:
            unread_notifications=0
    return {"unread_notifications":unread_notifications}


def _announcement_attachment():
    upload=request.files.get("attachment")
    if not upload or not upload.filename:
        return None
    filename=os.path.basename(upload.filename).replace("\x00","").strip()
    raw=upload.read()
    if not raw:
        return None
    if len(raw)>5*1024*1024:
        raise ValueError("Image attachment must be 5 MB or smaller.")
    signatures={
        "image/png": raw.startswith(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg": raw.startswith(b"\xff\xd8\xff"),
        "image/gif": raw.startswith((b"GIF87a",b"GIF89a")),
        "image/webp": len(raw)>=12 and raw[:4]==b"RIFF" and raw[8:12]==b"WEBP",
    }
    mime=(upload.mimetype or "").lower()
    if mime not in signatures or not signatures[mime]:
        raise ValueError("Attach a valid PNG, JPG, GIF, or WEBP image.")
    return {"attachment_data":raw,"attachment_mime":mime,"attachment_name":filename[:255]}


def _announcement_values():
    title=(request.form.get("title") or "").strip()
    body=(request.form.get("body") or "").strip()
    priority=(request.form.get("priority") or "NORMAL").upper()
    audience=(request.form.get("audience") or "PROJECT").upper()
    project_id=request.form.get("project_id",type=int)
    site=(request.form.get("site") or "").strip() or None
    biller_username=(request.form.get("biller_username") or "").strip() or None
    raw_expiry=(request.form.get("expires_at") or "").strip()
    try:
        expires_at=date.fromisoformat(raw_expiry) if raw_expiry else None
    except ValueError:
        raise ValueError("Invalid expiration date.")
    if not title or len(title)>180 or not body:
        raise ValueError("Enter an announcement title and instruction.")
    if priority not in ("NORMAL","IMPORTANT","URGENT") or audience not in ("ALL","PROJECT","SITE","BILLER"):
        raise ValueError("Invalid priority or audience.")
    if audience=="ALL" and g.user["role"]!="admin":
        raise ValueError("Only Admin can post to all billers.")
    if audience in ("PROJECT","SITE") and not project_id:
        raise ValueError("Select a project for this audience.")
    if audience=="BILLER" and not biller_username:
        raise ValueError("Enter the exact imported biller USERNAME.")
    if site not in (None,"Leyte","Manila"):
        raise ValueError("Select a valid site.")
    if g.user["role"]=="qc":
        allowed={int(p["id"]) for p in get_accessible_projects(g.user)}
        if audience=="ALL" or (audience in ("PROJECT","SITE","BILLER") and (not project_id or project_id not in allowed)):
            raise ValueError("QC can only post to assigned projects. Select one of your assigned projects.")
    return {"title":title,"body":body,"priority":priority,"audience":audience,
            "project_id":project_id if audience!="ALL" else None,"site":site,
            "biller_username":biller_username if audience=="BILLER" else None,
            "expires_at":expires_at}


@app.route("/announcements",methods=["GET","POST"])
@staff_required
def announcements():
    if request.method=="POST":
        try:
            values=_announcement_values()
            attachment=_announcement_attachment()
            with engine.begin() as conn:
                ensure_notification_tables(conn)
                conn.execute(text("""INSERT INTO announcements
                  (title,body,priority,audience,project_id,site,biller_username,expires_at,created_by,
                   attachment_data,attachment_mime,attachment_name)
                  VALUES(:title,:body,:priority,:audience,:project_id,:site,:biller_username,:expires_at,:created_by,
                   :attachment_data,:attachment_mime,:attachment_name)"""),
                  {**values,**(attachment or {"attachment_data":None,"attachment_mime":None,"attachment_name":None}),
                   "created_by":g.user["id"]})
            flash("Announcement posted successfully.","success")
            return redirect(url_for("announcements"))
        except ValueError as exc:
            flash(str(exc),"error")
    with engine.begin() as conn:
        ensure_notification_tables(conn)
    return render_template("announcements.html",projects=get_accessible_projects(g.user),db_status="Connected")


@app.get("/announcement-history")
@admin_required
def admin_announcement_history():
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        rows=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name,u.role author_role
          FROM announcements a LEFT JOIN projects p ON p.id=a.project_id
          LEFT JOIN app_users u ON u.id=a.created_by
          WHERE u.role IN ('admin','qc')
          ORDER BY a.is_archived,a.created_at DESC LIMIT 500""")).mappings().all()
    return render_template("admin_announcement_history.html",announcements=rows,db_status="Connected")


@app.route("/announcements/<int:announcement_id>/edit",methods=["GET","POST"])
@staff_required
def edit_announcement(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        item=conn.execute(text("""SELECT * FROM announcements WHERE id=:id AND
          (:admin OR created_by=:uid OR project_id IN (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
          {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]}).mappings().first()
    if not item: abort(404)
    if request.method=="POST":
        try:
            values=_announcement_values()
            attachment=_announcement_attachment()
            with engine.begin() as conn:
                if attachment:
                    conn.execute(text("""UPDATE announcements SET title=:title,body=:body,priority=:priority,
                      audience=:audience,project_id=:project_id,site=:site,biller_username=:biller_username,
                      expires_at=:expires_at,attachment_data=:attachment_data,attachment_mime=:attachment_mime,
                      attachment_name=:attachment_name,updated_at=NOW() WHERE id=:id"""),
                      {**values,**attachment,"id":announcement_id})
                else:
                    conn.execute(text("""UPDATE announcements SET title=:title,body=:body,priority=:priority,
                      audience=:audience,project_id=:project_id,site=:site,biller_username=:biller_username,
                      expires_at=:expires_at,updated_at=NOW() WHERE id=:id"""),{**values,"id":announcement_id})
            flash("Announcement updated.","success")
            return redirect(url_for("announcements"))
        except ValueError as exc:
            flash(str(exc),"error")
    return render_template("announcement_form.html",item=item,projects=get_accessible_projects(g.user),db_status="Connected")


@app.post("/announcements/<int:announcement_id>/archive")
@staff_required
def archive_announcement(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        result=conn.execute(text("""UPDATE announcements SET is_archived=TRUE,updated_at=NOW()
          WHERE id=:id AND (:admin OR created_by=:uid OR project_id IN
            (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
          {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]})
        if not result.rowcount: abort(404)
    flash("Announcement archived. Read history is preserved.","success")
    return redirect(url_for("announcements"))


@app.get("/notifications")
def my_notifications():
    if g.user["role"] not in ("biller","qc","supervisor"): abort(403)
    visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
    params={"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        rows=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name,
          (r.read_at IS NOT NULL) is_read FROM announcements a
          LEFT JOIN projects p ON p.id=a.project_id LEFT JOIN app_users u ON u.id=a.created_by
          LEFT JOIN announcement_reads r ON r.announcement_id=a.id AND r.user_id=:uid
          WHERE """ + visibility + """ ORDER BY a.created_at DESC"""),params).mappings().all()
    return render_template("my_notifications.html",notifications=rows,db_status="Connected")


@app.get("/notifications/<int:announcement_id>")
def notification_detail(announcement_id):
    if g.user["role"] not in ("biller","qc","supervisor"): abort(403)
    visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
    params={"id":announcement_id,"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        item=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name
          FROM announcements a LEFT JOIN projects p ON p.id=a.project_id
          LEFT JOIN app_users u ON u.id=a.created_by
          WHERE a.id=:id AND """ + visibility),params).mappings().first()
        if not item: abort(404)
        conn.execute(text("""INSERT INTO announcement_reads(announcement_id,user_id)
          VALUES(:aid,:uid) ON CONFLICT(announcement_id,user_id) DO NOTHING"""),
          {"aid":announcement_id,"uid":g.user["id"]})
    return render_template("notification_detail.html",item=item,db_status="Connected")


@app.get("/announcements/<int:announcement_id>/attachment")
def announcement_attachment(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        if g.user["role"] in ("biller","qc","supervisor"):
            visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
            params={"id":announcement_id,"uid":g.user["id"]}
            if g.user["role"]=="biller":
                params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
            row=conn.execute(text("""SELECT a.attachment_data,a.attachment_mime,a.attachment_name
              FROM announcements a WHERE a.id=:id AND """ + visibility),params).mappings().first()
        else:
            row=conn.execute(text("""SELECT a.attachment_data,a.attachment_mime,a.attachment_name
              FROM announcements a WHERE a.id=:id AND
              (:admin OR a.created_by=:uid OR a.project_id IN
                (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
              {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]}).mappings().first()
    if not row or not row["attachment_data"]: abort(404)
    return send_file(BytesIO(bytes(row["attachment_data"])),mimetype=row["attachment_mime"],
                     download_name=row["attachment_name"] or "announcement-image",as_attachment=False,
                     max_age=300)


@app.post("/notifications/<int:announcement_id>/read")
def mark_notification_read(announcement_id):
    if g.user["role"] not in ("biller","qc"): abort(403)
    visibility=_announcement_visible_sql() if g.user["role"]=="biller" else _qc_announcement_visible_sql()
    params={"id":announcement_id,"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        visible=conn.execute(text("SELECT a.id FROM announcements a WHERE a.id=:id AND " + visibility),
          params).scalar_one_or_none()
        if not visible: abort(404)
        conn.execute(text("""INSERT INTO announcement_reads(announcement_id,user_id) VALUES(:aid,:uid)
          ON CONFLICT(announcement_id,user_id) DO NOTHING"""),{"aid":announcement_id,"uid":g.user["id"]})
    return redirect(url_for("my_notifications"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)
),0) projected_woc
                      FROM {table} WHERE project_id=:pid AND work_date>=:start AND work_date<:end
                      GROUP BY work_date ORDER BY work_date
                    """),{"pid":project["id"],"start":month_start,"end":month_end}).mappings().all()
                    daily=[]
                    for src in rows:
                        row={"date":src["work_date"]}
                        for k in ("internal","external_wc","external_woc","projected_woc"): row[k]=float(src[k]) if src[k] is not None else None
                        row["internal_below"]=row["internal"] is not None and row["internal"]<97
                        for k in ("external_wc","external_woc","projected_woc"): row[k+"_below"]=row[k] is not None and row[k]<95
                        row["below"]=any(row[k] for k in ("internal_below","external_wc_below","external_woc_below","projected_woc_below")); daily.append(row)
                    latest={k:next((r[k] for r in reversed(daily) if r[k] is not None),None) for k in ("internal","external_wc","external_woc","projected_woc")}
                    defs=[("Internal Accuracy","internal","#2f9b72"),("External Accuracy · WC","external_wc","#4568e8"),("External Accuracy · WOC","external_woc","#8064d9"),("External Projected WOC","projected_woc","#d18b36")]
                    series=[]; width=780/max(1,len(daily)-1)
                    for label,key,color in defs:
                        pts=[]; details=[]
                        for idx,row in enumerate(daily):
                            v=row[key]
                            if v is not None:
                                x=60+idx*width; y=250-((max(50,min(100,v))-50)*4); pts.append(f"{x:.1f},{y:.1f}")
                                details.append({"x":f"{x:.1f}","y":f"{y:.1f}","value":f"{v:.2f}","date_label":row["date"].strftime("%d")})
                        if pts: series.append({"label":label,"key":key,"color":color,"points":" ".join(pts),"point_details":details})
                    project_views.append({"name":project["name"],"rows":daily,"latest":latest,"chart_series":series,"has_data":bool(daily)})
        except SQLAlchemyError: db_status="Connection error"
    return render_template("supervisor_daily_accuracy.html",month=selected_month,project_views=project_views,assigned_projects=assigned_projects,db_status=db_status)

@app.get("/")
def dashboard():
    if g.user["role"] == "biller":
        year = request.args.get("year", datetime.now().year, type=int)
        assigned_projects = get_accessible_projects(g.user)
        project_dashboards = []
        month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        totals = {"billed": 0.0, "audited": 0.0, "errors": 0.0, "disputes": 0.0}
        if engine:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                for project in assigned_projects:
                    rows = conn.execute(text("""
                        SELECT EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                          SUM(billed_processed) FILTER (WHERE source_type='EXTERNAL') AS external_billed,
                          SUM(billed_processed) FILTER (WHERE source_type='INTERNAL') AS internal_billed,
                          SUM(audited) FILTER (WHERE source_type='EXTERNAL') AS audited,
                          SUM(error_count) FILTER (WHERE source_type='EXTERNAL') AS errors,
                          SUM(accuracy_pct * audited) FILTER (WHERE source_type='INTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='INTERNAL' AND accuracy_pct IS NOT NULL),0) AS internal_accuracy,
                          SUM(accuracy_pct * audited) FILTER (WHERE source_type='EXTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_pct IS NOT NULL),0) AS external_accuracy_wc,
                          SUM(accuracy_woc_pct * audited) FILTER (WHERE source_type='EXTERNAL') /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL),0) AS external_accuracy_woc,
                          SUM(CASE WHEN source_type='EXTERNAL' AND
                            (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                            THEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC * audited ELSE 0 END) /
                            NULLIF(SUM(audited) FILTER (WHERE source_type='EXTERNAL' AND
                            (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'),0)
                            AS external_projected_woc,
                          COALESCE(SUM((
                            SELECT SUM(CASE
                              WHEN jsonb_typeof(kv.value)='number' THEN (kv.value #>> '{}')::NUMERIC
                              WHEN jsonb_typeof(kv.value)='string' AND btrim(kv.value #>> '{}') ~ '^[0-9]+([.][0-9]+)?$'
                                THEN btrim(kv.value #>> '{}')::NUMERIC
                              ELSE 0 END)
                            FROM jsonb_each(d.source_details) kv
                            WHERE regexp_replace(lower(kv.key),'[^a-z0-9]','','g')='disputewoc'
                          )) FILTER (WHERE source_type='EXTERNAL'),0) AS disputes
                        FROM daily_biller_accuracy d
                        WHERE project_id=:project_id
                          AND site=:site
                          AND lower(btrim(biller_name))=lower(btrim(:biller_username))
                          AND EXTRACT(YEAR FROM work_date)=:year
                        GROUP BY EXTRACT(MONTH FROM work_date)
                        ORDER BY report_month
                    """), {
                        "project_id": project["id"], "site": g.user["assigned_site"],
                        "biller_username": g.user["biller_username"], "year": year
                    }).mappings().all()
                    by_month = {int(r["report_month"]): dict(r) for r in rows}
                    # ACT External workbooks are project-wide (no biller USER column).
                    # Share those External accuracy values with ACT billers without
                    # attributing project-wide volume or errors to an individual.
                    if project["name"].strip().upper() == "ACT":
                        project_external = conn.execute(text("""
                            SELECT EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                              SUM(accuracy_pct * audited) / NULLIF(SUM(audited) FILTER (WHERE accuracy_pct IS NOT NULL),0) AS external_accuracy_wc,
                              SUM(accuracy_woc_pct * audited) / NULLIF(SUM(audited) FILTER (WHERE accuracy_woc_pct IS NOT NULL),0) AS external_accuracy_woc,
                              SUM(CASE WHEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'
                                THEN (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC')::NUMERIC * audited ELSE 0 END) /
                                NULLIF(SUM(audited) FILTER (WHERE (source_details ->> 'PER AUDITED PROJECTED ACCURACY - WOC') ~ '^[0-9]+([.][0-9]+)?$'),0)
                                AS external_projected_woc
                            FROM daily_project_accuracy
                            WHERE project_id=:project_id AND site=:site AND source_type='EXTERNAL'
                              AND EXTRACT(YEAR FROM work_date)=:year
                            GROUP BY EXTRACT(MONTH FROM work_date)
                        """), {"project_id":project["id"],"site":g.user["assigned_site"],"year":year}).mappings().all()
                        for project_row in project_external:
                            target = by_month.setdefault(int(project_row["report_month"]), {"report_month":int(project_row["report_month"])})
                            if target.get("external_accuracy_wc") is None:
                                target["external_accuracy_wc"] = project_row["external_accuracy_wc"]
                            if target.get("external_accuracy_woc") is None:
                                target["external_accuracy_woc"] = project_row["external_accuracy_woc"]
                            if target.get("external_projected_woc") is None:
                                target["external_projected_woc"] = project_row["external_projected_woc"]
                    monthly = []
                    for month in range(1, 13):
                        r = by_month.get(month, {})
                        billed = r.get("external_billed")
                        if billed is None:
                            billed = r.get("internal_billed")
                        monthly.append({
                            "month": month_labels[month-1],
                            "billed": float(billed) if billed is not None else None,
                            "audited": float(r["audited"]) if r.get("audited") is not None else None,
                            "errors": float(r["errors"]) if r.get("errors") is not None else None,
                            "disputes": float(r["disputes"]) if r.get("disputes") is not None else None,
                            "internal": float(r["internal_accuracy"]) if r.get("internal_accuracy") is not None else None,
                            "external_wc": float(r["external_accuracy_wc"]) if r.get("external_accuracy_wc") is not None else None,
                            "external_woc": float(r["external_accuracy_woc"]) if r.get("external_accuracy_woc") is not None else None,
                            "external_projected_woc": float(r["external_projected_woc"]) if r.get("external_projected_woc") is not None else None,
                        })
                    def total(key):
                        return sum(r[key] or 0 for r in monthly)
                    project_totals = {"billed":total("billed"),"audited":total("audited"),
                                      "errors":total("errors"),"disputes":total("disputes")}
                    for key in totals:
                        totals[key] += project_totals[key]
                    def latest(key):
                        available = [r[key] for r in monthly if r[key] is not None]
                        return available[-1] if available else None
                    latest_internal, latest_wc, latest_woc = latest("internal"), latest("external_wc"), latest("external_woc")
                    below = []
                    if latest_internal is not None and latest_internal < 97:
                        below.append({"label":"Internal Accuracy","value":latest_internal,"target":97})
                    if latest_wc is not None and latest_wc < 95:
                        below.append({"label":"External Accuracy · WC","value":latest_wc,"target":95})
                    if latest_woc is not None and latest_woc < 95:
                        below.append({"label":"External Accuracy · WOC","value":latest_woc,"target":95})
                    series_defs = [("Internal Accuracy","internal","#2f9b72"),
                                   ("External Accuracy · WC","external_wc","#4568e8"),
                                   ("External Accuracy · WOC","external_woc","#8064d9")]
                    trend_series = []
                    for label, key, color in series_defs:
                        points = []
                        for idx, row in enumerate(monthly):
                            value = row[key]
                            if value is not None:
                                x = 48 + idx * 58
                                y = 204 - ((max(80, min(100, value))-80)*7.2)
                                points.append(f"{x:.1f},{y:.1f}")
                        if points:
                            trend_series.append({"label":label,"color":color,"points":" ".join(points)})
                    project_dashboards.append({
                        "name":project["name"],"monthly":monthly,"totals":project_totals,
                        "latest_internal":latest_internal,"latest_wc":latest_wc,"latest_woc":latest_woc,
                        "below":below,"trend_series":trend_series,"has_data":bool(rows) or bool(by_month)
                    })
        return render_template("biller_dashboard.html",year=year,month_labels=month_labels,
            assigned_projects=assigned_projects,project_dashboards=project_dashboards,
            totals=totals,site=g.user["assigned_site"],db_status="Connected")

    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    selected_rows = []
    project_summaries = []
    comparison_rows = []
    below_target = []
    trend_series = []
    month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

    def number(value):
        return float(value) if value is not None else 0.0

    def latest_value(month_rows, key):
        available = [r for r in month_rows if r.get(key) is not None]
        if not available:
            return None
        latest = max(available, key=lambda r: int(r["report_month"]))
        return number(latest[key])

    def make_summary(project, month_rows, selected_site):
        external_wc = latest_value(month_rows, "external_accuracy_wc")
        external_woc = latest_value(month_rows, "external_accuracy_woc")
        external_projected_woc = latest_value(month_rows, "external_projected_woc")
        internal = latest_value(month_rows, "internal_accuracy")
        external_target = 95.0  # SAIA External WC and WOC target
        internal_target = 97.0
        return {
            "project_id": project["id"],
            "project": project["name"],
            "site": selected_site or "All Sites",
            "billed": sum(number(r["billed_processed"]) for r in month_rows),
            "audited": sum(number(r["audited"]) for r in month_rows),
            "errors": sum(number(r["error_count"]) for r in month_rows),
            "disputes": sum(number(r["disputes"]) for r in month_rows),
            "external_wc": external_wc,
            "external_woc": external_woc,
            "external_projected_woc": external_projected_woc,
            "internal": internal,
            "external_target": external_target,
            "internal_target": internal_target,
            "external_below": external_wc is not None and external_wc < external_target,
            "woc_below": external_woc is not None and external_woc < external_target,
            "projected_woc_below": external_projected_woc is not None and external_projected_woc < external_target,
            "internal_below": internal is not None and internal < internal_target,
            "has_data": bool(month_rows),
        }

    # Cache monthly rows for this request. The dashboard previously queried
    # the same project/site repeatedly for summaries, totals, and chart data.
    monthly_rows_cache = {}

    def monthly_rows_for(pid, selected_site):
        cache_key = (int(pid), selected_site)
        if cache_key not in monthly_rows_cache:
            monthly_rows_cache[cache_key] = get_monthly_rows(pid, year, selected_site)
        return monthly_rows_cache[cache_key]

    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_accessible_projects()
            project_id = resolve_project_selection(projects, project_id)
            if project_id is not None and not project_is_accessible(project_id):
                abort(403)
            selected_project = next((p for p in projects if p["id"] == project_id), None)
            if selected_project:
                selected_rows = monthly_rows_for(project_id, site)
                if site is None:
                    for site_name in ("Leyte", "Manila"):
                        site_rows = monthly_rows_for(project_id, site_name)
                        comparison_rows.append(make_summary(selected_project, site_rows, site_name))
                else:
                    comparison_rows.append(make_summary(selected_project, selected_rows, site))
            else:
                for project in projects:
                    project_rows = monthly_rows_for(project["id"], site)
                    project_summaries.append(make_summary(project, project_rows, site))
                comparison_rows = project_summaries

            # Dashboard totals are volume totals only. Accuracy percentages are never
            # averaged across different projects.
            total_rows = [selected_rows] if selected_project else [
                monthly_rows_for(p["id"], site) for p in projects
            ]
            totals = {
                "billed": sum(number(r["billed_processed"]) for group in total_rows for r in group),
                "audited": sum(number(r["audited"]) for group in total_rows for r in group),
                "errors": sum(number(r["error_count"]) for group in total_rows for r in group),
                "disputes": sum(number(r["disputes"]) for group in total_rows for r in group),
            }

            # Keep the existing per-project trend lines and add monthly hover markers.
            # Each marker tooltip reports all three source metrics for that project/month.
            palette = ["#4568e8", "#8064d9", "#2d9eb5", "#d18a35", "#2f9b72", "#c65b78"]
            if selected_project:
                chart_rows = selected_rows
                definitions = [
                    ("External Accuracy - WC", "external_accuracy_wc", palette[0]),
                    ("External Accuracy - WOC", "external_accuracy_woc", palette[1]),
                    ("External Accuracy - Projected WOC", "external_projected_woc", palette[3]),
                    ("Internal Accuracy", "internal_accuracy", palette[2]),
                ]
                for label, key, color in definitions:
                    values = {int(r["report_month"]): number(r[key]) for r in chart_rows if r.get(key) is not None}
                    points, markers = [], []
                    for month_num, value in sorted(values.items()):
                        x = 58 + (month_num - 1) * 59
                        y = 210 - ((max(80, min(100, value)) - 80) * 8)
                        points.append(f"{x:.1f},{y:.1f}")
                        month_row = next((r for r in chart_rows if int(r["report_month"]) == month_num), {})
                        tooltip_values = [
                            ("Internal Accuracy", month_row.get("internal_accuracy")),
                            ("External Accuracy - WC", month_row.get("external_accuracy_wc")),
                            ("External Accuracy - WOC", month_row.get("external_accuracy_woc")),
                            ("External Accuracy - Projected WOC", month_row.get("external_projected_woc")),
                        ]
                        tooltip = [f"{month_labels[month_num-1]}"]
                        tooltip.extend(f"{name}: {float(v):.2f}%" if v is not None else f"{name}: No data"
                                       for name, v in tooltip_values)
                        markers.append({"x": f"{x:.1f}", "y": f"{y:.1f}", "value": f"{value:.2f}", "title": " | ".join(tooltip)})
                    if points:
                        trend_series.append({"label": label, "color": color, "points": " ".join(points), "markers": markers})
            else:
                for index, project in enumerate(projects):
                    chart_rows = monthly_rows_for(project["id"], site)
                    values = {int(r["report_month"]): number(r["external_accuracy_woc"])
                              for r in chart_rows if r.get("external_accuracy_woc") is not None}
                    points, markers = [], []
                    for month_num, value in sorted(values.items()):
                        x = 58 + (month_num - 1) * 59
                        y = 210 - ((max(80, min(100, value)) - 80) * 8)
                        points.append(f"{x:.1f},{y:.1f}")
                        month_row = next((r for r in chart_rows if int(r["report_month"]) == month_num), {})
                        tooltip_values = [
                            ("Internal Accuracy", month_row.get("internal_accuracy")),
                            ("External Accuracy - WC", month_row.get("external_accuracy_wc")),
                            ("External Accuracy - WOC", month_row.get("external_accuracy_woc")),
                            ("External Accuracy - Projected WOC", month_row.get("external_projected_woc")),
                        ]
                        tooltip = [f"{month_labels[month_num-1]}"]
                        tooltip.extend(f"{name}: {float(v):.2f}%" if v is not None else f"{name}: No data"
                                       for name, v in tooltip_values)
                        markers.append({"x": f"{x:.1f}", "y": f"{y:.1f}", "value": f"{value:.2f}", "title": " | ".join(tooltip)})
                    if points:
                        trend_series.append({
                            "label": project["name"], "color": palette[index % len(palette)],
                            "points": " ".join(points), "markers": markers,
                        })

            for summary in comparison_rows:
                if not summary["has_data"]:
                    continue
                for metric, value, target in (
                    ("External Accuracy - WC", summary["external_wc"], summary["external_target"]),
                    ("External Accuracy - WOC", summary["external_woc"], summary["external_target"]),
                    ("External Accuracy - Projected WOC", summary["external_projected_woc"], summary["external_target"]),
                    ("Internal Accuracy", summary["internal"], summary["internal_target"]),
                ):
                    if value is not None and value < target:
                        below_target.append({
                            "project": summary["project"],
                            "site": summary["site"],
                            "metric": metric,
                            "value": value,
                            "target": target,
                        })
        except SQLAlchemyError:
            db_status = "Connection error"
            totals = {"billed": 0, "audited": 0, "errors": 0, "disputes": 0}
    else:
        totals = {"billed": 0, "audited": 0, "errors": 0, "disputes": 0}

    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "dashboard.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        selected_rows=selected_rows,
        totals=totals,
        comparison_rows=comparison_rows,
        below_target=below_target,
        trend_series=trend_series,
        month_labels=month_labels,
        db_status=db_status,
    )

@app.get("/running-accuracy")
def running_accuracy():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_accessible_projects()
            project_id = resolve_project_selection(projects, project_id)
            if project_id is not None and not project_is_accessible(project_id):
                abort(403)
            rows = get_monthly_rows(project_id, year, site)
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "running_accuracy.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        db_status=db_status,
    )

 


def build_monthly_report_data(project_id, site, year, month):
    if not engine or not project_is_accessible(project_id):
        abort(403)
    with engine.begin() as conn:
        ensure_daily_table(conn)
        records = conn.execute(text("""
            SELECT source_type, work_date, biller_name, billed_processed, audited,
                   error_count, accuracy_pct, accuracy_woc_pct, source_details
            FROM daily_biller_accuracy
            WHERE project_id=:project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site=CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date)=:year
              AND EXTRACT(MONTH FROM work_date)=:month
            UNION ALL
            SELECT source_type, work_date, NULL::VARCHAR AS biller_name, billed_processed, audited,
                   error_count, accuracy_pct, accuracy_woc_pct, source_details
            FROM daily_project_accuracy
            WHERE project_id=:project_id
              AND (CAST(:site AS VARCHAR) IS NULL OR site=CAST(:site AS VARCHAR))
              AND EXTRACT(YEAR FROM work_date)=:year
              AND EXTRACT(MONTH FROM work_date)=:month
            ORDER BY work_date, source_type, biller_name
        """), {"project_id":project_id,"site":site,"year":year,"month":month}).mappings().all()
    daily = {}
    field_errors = {}
    totals = {
        "billed_processed":0.0,"external_audited":0.0,"external_errors":0.0,
        "internal_audited":0.0,"internal_errors":0.0,
    }
    weighted = {"internal":[0.0,0.0],"external_wc":[0.0,0.0],"external_woc":[0.0,0.0]}
    excluded = {
        "BILLER DISPLAY NAME","SITE","BILLER CLASSIFICATION","_ACT_FIELD_COLUMNS","FIELDS","ERROR CATEGORY",
        "ROOT CAUSE","DATE","USER","NAME","BILLS PROCESSED","AUDITED","ERROR",
        "ACCURACY","PER AUDITED ACCURACY","PER AUDITED ACCURACY - WOC",
    }
    for rec in records:
        day = rec["work_date"]
        row = daily.setdefault(day, {
            "date":day,"billed_processed":None,"external_audited":None,"external_errors":None,
            "_external_billed_processed":None,"_internal_billed_processed":None,
            "internal_audited":None,"internal_errors":None,
            "internal_accuracy":None,"external_wc":None,"external_woc":None,
            "_internal":[0.0,0.0],"_external_wc":[0.0,0.0],"_external_woc":[0.0,0.0],
        })
        source = rec["source_type"]
        audited = float(rec["audited"] or 0)
        error_count = float(rec["error_count"] or 0)
        if source == "EXTERNAL":
            for key, val in (("billed_processed",rec["billed_processed"]),("external_audited",rec["audited"]),("external_errors",rec["error_count"])):
                if val is not None:
                    row[key] = (row[key] or 0.0) + float(val)
                    if key != "billed_processed":
                        totals[key] += float(val)
            if rec["billed_processed"] is not None:
                row["_external_billed_processed"] = (row["_external_billed_processed"] or 0.0) + float(rec["billed_processed"])
            if rec["accuracy_pct"] is not None and audited > 0:
                row["_external_wc"][0] += float(rec["accuracy_pct"])*audited
                row["_external_wc"][1] += audited
                weighted["external_wc"][0] += float(rec["accuracy_pct"])*audited
                weighted["external_wc"][1] += audited
            if rec["accuracy_woc_pct"] is not None and audited > 0:
                row["_external_woc"][0] += float(rec["accuracy_woc_pct"])*audited
                row["_external_woc"][1] += audited
                weighted["external_woc"][0] += float(rec["accuracy_woc_pct"])*audited
                weighted["external_woc"][1] += audited
            details = rec["source_details"] or {}
            # ACT stores its individual field-error columns from Excel column S onward.
            # The parser records those headers explicitly because source_details is JSON
            # and no longer retains the original worksheet column positions.
            act_field_columns = set(details.get("_ACT_FIELD_COLUMNS", []))
            for key, value in details.items():
                normalized = str(key).strip().upper()
                if normalized == "_ACT_FIELD_COLUMNS":
                    continue
                if act_field_columns:
                    if key not in act_field_columns:
                        continue
                elif not normalized.startswith("ZB"):
                    continue
                if normalized in excluded or not re.search(r"[A-Z]", normalized):
                    continue
                try:
                    number = float(str(value).replace(",","").strip())
                    # Only positive numeric values represent field errors.
                    # Zero, blanks, text, and negative values are not counted.
                    if number <= 0:
                        continue
                except (TypeError,ValueError):
                    continue
                field_errors[key] = field_errors.get(key,0.0) + number
        elif source == "INTERNAL":
            if rec["billed_processed"] is not None:
                row["_internal_billed_processed"] = (row["_internal_billed_processed"] or 0.0) + float(rec["billed_processed"])
            for key, val in (("internal_audited",rec["audited"]),("internal_errors",rec["error_count"])):
                if val is not None:
                    row[key] = (row[key] or 0.0) + float(val)
                    totals[key] += float(val)
            if rec["accuracy_pct"] is not None and audited > 0:
                row["_internal"][0] += float(rec["accuracy_pct"])*audited
                row["_internal"][1] += audited
                weighted["internal"][0] += float(rec["accuracy_pct"])*audited
                weighted["internal"][1] += audited
    def pct(pair):
        return pair[0]/pair[1] if pair[1] else None
    daily_rows=[]
    for day,row in sorted(daily.items()):
        # Prefer External billed-processed totals; use Internal only when External
        # has no billed-processed value for that date.
        external_billed = row.pop("_external_billed_processed")
        internal_billed = row.pop("_internal_billed_processed")
        row["billed_processed"] = external_billed if external_billed is not None else internal_billed
        if row["billed_processed"] is not None:
            totals["billed_processed"] += row["billed_processed"]
        row["internal_accuracy"]=pct(row.pop("_internal"))
        row["external_wc"]=pct(row.pop("_external_wc"))
        row["external_woc"]=pct(row.pop("_external_woc"))
        daily_rows.append(row)
    project = next((p for p in get_accessible_projects() if int(p["id"])==int(project_id)),None)
    return {
        "project":project["name"] if project else "Project",
        "site":site or "All Sites","year":year,"month":month,
        "daily_rows":daily_rows,"totals":totals,"field_errors":sorted(field_errors.items(),key=lambda x:(-x[1],x[0].lower())),
        "internal_accuracy":pct(weighted["internal"]),
        "external_wc":pct(weighted["external_wc"]),
        "external_woc":pct(weighted["external_woc"]),
    }


@app.get("/monthly-reports")
def monthly_reports():
    current_year=datetime.now().year
    year=request.args.get("year",current_year,type=int)
    month=request.args.get("month",datetime.now().month,type=int)
    project_id=request.args.get("project_id",type=int)
    site=request.args.get("site") or None
    if site not in (None,"Leyte","Manila"): site=None
    projects=get_accessible_projects()
    project_id=resolve_project_selection(projects, project_id)
    if project_id is not None and not project_is_accessible(project_id): abort(403)
    report=None
    db_status="Not configured"
    if engine:
        try:
            with engine.connect() as conn: conn.execute(text("SELECT 1"))
            db_status="Connected"
            if project_id is not None:
                report=build_monthly_report_data(project_id,site,year,month)
        except SQLAlchemyError:
            db_status="Connection error"
    return render_template("monthly_reports.html",projects=projects,project_id=project_id,site=site,
        year=year,month=month,sites=["Leyte","Manila"],report=report,db_status=db_status,
        year_options=list(range(current_year-3,current_year+2)),
        month_options=[{"number":i,"name":date(2000,i,1).strftime("%B")} for i in range(1,13)])


@app.get("/monthly-reports/export/<format>")
def monthly_reports_export(format):
    if format not in ("xlsx","pdf"): abort(404)
    project_id=request.args.get("project_id",type=int)
    year=request.args.get("year",type=int)
    month=request.args.get("month",type=int)
    site=request.args.get("site") or None
    if site not in (None,"Leyte","Manila"): site=None
    if not project_id or not year or not month or month not in range(1,13):
        abort(400)
    report=build_monthly_report_data(project_id,site,year,month)
    filename=f"Monthly_Report_{re.sub(r'[^A-Za-z0-9_-]+','_',report['project'])}_{year}_{month:02d}"
    if format=="xlsx":
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
        wb=Workbook()
        ws=wb.active; ws.title="Monthly Summary"
        ws.append(["MONTHLY PERFORMANCE REPORT"])
        ws.append(["Project",report["project"],"Site",report["site"],"Period",f"{date(year,month,1).strftime('%B')} {year}"])
        ws.append([])
        ws.append(["Metric","Value"])
        for label,key in [
            ("Bills Processed","billed_processed"),("External Audited","external_audited"),
            ("External Errors","external_errors"),("Internal Audited","internal_audited"),
            ("Internal Errors","internal_errors"),("Internal Accuracy","internal_accuracy"),
            ("External Accuracy - WC","external_wc"),("External Accuracy - WOC","external_woc")]:
            value=report["totals"].get(key) if key in report["totals"] else report.get(key)
            ws.append([label, value if value is not None else ""])
        ws.append([])
        ws.append(["DAILY BREAKDOWN"])
        headers=["Date","Bills Processed (External / Internal fallback)","Audited (External)","Errors (External)",
                 "Audited (Internal)","Errors (Internal)","Internal Accuracy","External WC","External WOC"]
        ws.append(headers)
        for r in report["daily_rows"]:
            ws.append([r["date"],r["billed_processed"],r["external_audited"],r["external_errors"],
                r["internal_audited"],r["internal_errors"],r["internal_accuracy"],r["external_wc"],r["external_woc"]])
        field=wb.create_sheet("External Field Errors")
        field.append(["Field","Error Count"])
        for name,count in report["field_errors"]: field.append([name,count])
        for sheet in wb.worksheets:
            sheet.freeze_panes="A5" if sheet==ws else "A2"
            sheet.auto_filter.ref=sheet.dimensions
            for cell in sheet[1]:
                cell.font=Font(bold=True,color="FFFFFF")
                cell.fill=PatternFill("solid",fgColor="17365D")
            for col in sheet.columns:
                width=min(34,max(12,max(len(str(c.value or "")) for c in col)+2))
                sheet.column_dimensions[get_column_letter(col[0].column)].width=width
            for row_cells in sheet.iter_rows():
                for cell in row_cells:
                    cell.alignment=Alignment(vertical="center")
        for row in ws.iter_rows(min_row=5):
            if row[0].value in ("Internal Accuracy","External Accuracy - WC","External Accuracy - WOC") and isinstance(row[1].value,(int,float)):
                row[1].number_format='0.00"%"'
        output=BytesIO(); wb.save(output); output.seek(0)
        from flask import send_file
        return send_file(output,as_attachment=True,download_name=filename+".xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import landscape, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    output=BytesIO()
    doc=SimpleDocTemplate(output,pagesize=landscape(A4),rightMargin=12*mm,leftMargin=12*mm,topMargin=12*mm,bottomMargin=12*mm)
    styles=getSampleStyleSheet()
    story=[Paragraph("Monthly Performance Report",styles["Title"]),
           Paragraph(f"{report['project']} · {report['site']} · {date(year,month,1).strftime('%B %Y')}",styles["Normal"]),Spacer(1,8)]
    def fmt(v): return f"{float(v):,.2f}%" if v is not None else "—"
    summary_data=[["Metric","Value"],
        ["Bills Processed",f"{report['totals']['billed_processed']:,.0f}"],
        ["External Audited",f"{report['totals']['external_audited']:,.0f}"],
        ["External Errors",f"{report['totals']['external_errors']:,.0f}"],
        ["Internal Audited",f"{report['totals']['internal_audited']:,.0f}"],
        ["Internal Errors",f"{report['totals']['internal_errors']:,.0f}"],
        ["Internal Accuracy",fmt(report["internal_accuracy"])],
        ["External Accuracy - WC",fmt(report["external_wc"])],
        ["External Accuracy - WOC",fmt(report["external_woc"])]]
    summary=Table(summary_data,colWidths=[65*mm,35*mm])
    summary.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#17365D")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.HexColor("#d8e0ea")),("PADDING",(0,0),(-1,-1),5)]))
    story.extend([summary,Spacer(1,10),Paragraph("Daily Breakdown",styles["Heading2"])])
    daily_data=[["Date","Bills Proc. (Ext./Int.)","Ext. Audited","Ext. Errors","Int. Audited","Int. Errors","Internal","Ext. WC","Ext. WOC"]]
    for r in report["daily_rows"]:
        daily_data.append([r["date"].strftime("%b %d"),f"{r['billed_processed'] or 0:,.0f}",f"{r['external_audited'] or 0:,.0f}",
            f"{r['external_errors'] or 0:,.0f}",f"{r['internal_audited'] or 0:,.0f}",f"{r['internal_errors'] or 0:,.0f}",
            fmt(r["internal_accuracy"]),fmt(r["external_wc"]),fmt(r["external_woc"])])
    daily=Table(daily_data,repeatRows=1)
    daily.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#eaf0f7")),("GRID",(0,0),(-1,-1),.25,colors.HexColor("#d8e0ea")),("FONTSIZE",(0,0),(-1,-1),7),("PADDING",(0,0),(-1,-1),4)]))
    story.extend([daily,Spacer(1,10),Paragraph("External Field Error Counts",styles["Heading2"])])
    fields=[["Field","Error Count"]]+[[name,f"{count:,.0f}"] for name,count in report["field_errors"]]
    ft=Table(fields,repeatRows=1,colWidths=[110*mm,35*mm])
    ft.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#eaf0f7")),("GRID",(0,0),(-1,-1),.25,colors.HexColor("#d8e0ea")),("PADDING",(0,0),(-1,-1),4)]))
    story.append(ft); doc.build(story); output.seek(0)
    from flask import send_file
    return send_file(output,as_attachment=True,download_name=filename+".pdf",mimetype="application/pdf")


@app.get("/accuracy-trends")
def accuracy_trends():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status, projects = "Not configured", []
    monthly, summaries, insights = {}, [], []
    month_labels = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    palette = ["#2463eb", "#8064d9", "#0f9f91", "#d18a35", "#c65353", "#2d9eb5"]
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                project_ids = [int(p["id"]) for p in projects]
                if project_ids:
                    records = conn.execute(text("""
                        SELECT project_id, source_type,
                               EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                               SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN accuracy_pct * audited ELSE 0 END)
                                 / NULLIF(SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END), 0) AS accuracy,
                               SUM(CASE WHEN accuracy_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END) AS accuracy_weight,
                               SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN accuracy_woc_pct * audited ELSE 0 END)
                                 / NULLIF(SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END), 0) AS accuracy_woc,
                               SUM(CASE WHEN source_type='EXTERNAL' AND accuracy_woc_pct IS NOT NULL AND audited > 0 THEN audited ELSE 0 END) AS accuracy_woc_weight
                        FROM daily_biller_accuracy
                        WHERE project_id = ANY(:project_ids)
                          AND (:project_id IS NULL OR project_id = :project_id)
                          AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
                          AND EXTRACT(YEAR FROM work_date) = :year
                        GROUP BY project_id, source_type, EXTRACT(MONTH FROM work_date)
                        ORDER BY project_id, source_type, report_month
                    """), {"project_ids":project_ids,"project_id":project_id,"site":site,"year":year}).mappings().all()
                    for rec in records:
                        pid, month, source = int(rec["project_id"]), int(rec["report_month"]), rec["source_type"]
                        monthly.setdefault(pid, {}).setdefault(month, {})[source] = {
                            "accuracy": float(rec["accuracy"]) if rec["accuracy"] is not None else None,
                            "weight": float(rec["accuracy_weight"] or 0),
                            "accuracy_woc": float(rec["accuracy_woc"]) if rec["accuracy_woc"] is not None else None,
                            "accuracy_woc_weight": float(rec["accuracy_woc_weight"] or 0),
                        }
                    chosen = [p for p in projects if project_id is None or int(p["id"]) == project_id]
                    for project in chosen:
                        pid = int(project["id"])
                        pmonths = monthly.get(pid, {})
                        sums = {"internal":[0.0,0.0],"external_wc":[0.0,0.0],"external_woc":[0.0,0.0]}
                        month_rows = []
                        for m in range(1,13):
                            data = pmonths.get(m,{})
                            internal, external = data.get("INTERNAL",{}), data.get("EXTERNAL",{})
                            iv, ev, ew = internal.get("accuracy"), external.get("accuracy"), external.get("accuracy_woc")
                            for key,value,weight in (
                                ("internal",iv,internal.get("weight",0)),
                                ("external_wc",ev,external.get("weight",0)),
                                ("external_woc",ew,external.get("accuracy_woc_weight",0)),
                            ):
                                if value is not None:
                                    sums[key][0] += value * weight
                                    sums[key][1] += weight
                            if data:
                                month_rows.append({
                                    "month_name":month_labels[m-1],"internal":iv,"external_wc":ev,"external_woc":ew,
                                    "internal_status":"ON TARGET" if iv is not None and iv >= 97 else ("BELOW TARGET" if iv is not None else "NO DATA"),
                                    "external_status":"ON TARGET" if ev is not None and ev >= 95 else ("BELOW TARGET" if ev is not None else "NO DATA"),
                                })
                        avg = lambda pair: pair[0]/pair[1] if pair[1] else None
                        summaries.append({"project_id":pid,"project":project["name"],"internal":avg(sums["internal"]),
                                          "external_wc":avg(sums["external_wc"]),"external_woc":avg(sums["external_woc"]),
                                          "month_rows":month_rows})
                        for label,key,source,metric,target in (
                            ("Internal","internal","INTERNAL","accuracy",97.0),
                            ("External WC","external_wc","EXTERNAL","accuracy",95.0),
                            ("External WOC","external_woc","EXTERNAL","accuracy_woc",95.0),
                        ):
                            vals=[]
                            for m in range(1,13):
                                v=pmonths.get(m,{}).get(source,{}).get(metric)
                                if v is not None: vals.append((m,v))
                            if len(vals)>=2:
                                pm,pv=vals[-2]; lm,lv=vals[-1]; delta=lv-pv
                                insights.append({"project":project["name"],"metric":label,"previous_month":month_labels[pm-1],
                                    "latest_month":month_labels[lm-1],"latest":lv,"delta":delta,
                                    "direction":"Improved" if delta>0.00005 else ("Declined" if delta < -0.00005 else "Unchanged")})
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    selected_summary = next((s for s in summaries if s["project_id"] == project_id), None)
    def series_for(source, metric, series_color=None):
        output=[]
        chosen=[p for p in projects if project_id is None or int(p["id"]) == project_id]
        for idx,project in enumerate(chosen):
            points=[]
            markers=[]
            month_values=[]
            available_values=[]
            for m in range(1,13):
                value=monthly.get(int(project["id"]),{}).get(m,{}).get(source,{}).get(metric)
                month_values.append({"month":month_labels[m-1],"value":float(value) if value is not None else None})
                if value is not None:
                    available_values.append(float(value))
                    x=65+(m-1)*60
                    y=270-(max(70,min(100,value))-70)*(200/30)
                    points.append(f"{x:.1f},{y:.1f}")
                    markers.append({"x":f"{x:.1f}","y":f"{y:.1f}","value":f"{value:.2f}","month":month_labels[m-1]})
            if points:
                output.append({"label":project["name"],"color":series_color or palette[idx%len(palette)],
                               "points":" ".join(points),"markers":markers,"months":month_values,
                               "latest":available_values[-1] if available_values else None})
        return output
    return render_template("accuracy_trends.html",year=year,project_id=project_id,site=site,sites=["Leyte","Manila"],
        projects=projects,selected_project=selected_project,selected_summary=selected_summary,summaries=summaries,
        insights=insights,month_labels=month_labels,internal_series=series_for("INTERNAL","accuracy"),
        external_wc_series=series_for("EXTERNAL","accuracy","#2463eb"),external_woc_series=series_for("EXTERNAL","accuracy_woc","#0f9f91"),
        db_status=db_status,year_options=list(range(current_year-2,current_year+2)))

@app.get("/biller-classification")
def biller_classification():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    source_type = (request.args.get("source_type") or "EXTERNAL").upper()
    if source_type not in ("EXTERNAL", "INTERNAL"):
        source_type = "EXTERNAL"
    if site not in (None, "Leyte", "Manila"):
        site = None

    db_status = "Not configured"
    projects, monthly_averages = [], {}
    classification_names = ["Seasoned", "Intermediate", "Trainees"]
    months = [
        {"number": 1, "name": "Jan"}, {"number": 2, "name": "Feb"},
        {"number": 3, "name": "Mar"}, {"number": 4, "name": "Apr"},
        {"number": 5, "name": "May"}, {"number": 6, "name": "Jun"},
        {"number": 7, "name": "Jul"}, {"number": 8, "name": "Aug"},
        {"number": 9, "name": "Sep"}, {"number": 10, "name": "Oct"},
        {"number": 11, "name": "Nov"}, {"number": 12, "name": "Dec"},
    ]
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                project_ids = [int(p["id"]) for p in projects]
                if project_ids:
                    result = conn.execute(text("""
                        WITH external_classification AS (
                            SELECT DISTINCT ON (
                                d.project_id, COALESCE(d.site, ''),
                                EXTRACT(MONTH FROM d.work_date)::INTEGER,
                                lower(d.biller_name)
                            )
                                d.project_id, d.site,
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                lower(d.biller_name) AS biller_key,
                                CASE
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) = 'seasoned' THEN 'Seasoned'
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) = 'intermediate' THEN 'Intermediate'
                                    WHEN lower(btrim(d.source_details ->> 'BILLER CLASSIFICATION')) IN ('trainee', 'trainees') THEN 'Trainees'
                                    ELSE NULL
                                END AS classification
                            FROM daily_biller_accuracy d
                            WHERE d.source_type = 'EXTERNAL'
                              AND d.project_id = ANY(:project_ids)
                              AND (:project_id IS NULL OR d.project_id = :project_id)
                              AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                            ORDER BY d.project_id, COALESCE(d.site, ''),
                                EXTRACT(MONTH FROM d.work_date)::INTEGER,
                                lower(d.biller_name), d.work_date DESC, d.imported_at DESC
                        ),
                        selected_accuracy AS (
                            SELECT
                                d.project_id, d.site,
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                lower(d.biller_name) AS biller_key,
                                d.accuracy_pct
                            FROM daily_biller_accuracy d
                            WHERE d.source_type = :source_type
                              AND d.project_id = ANY(:project_ids)
                              AND (:project_id IS NULL OR d.project_id = :project_id)
                              AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                              AND d.accuracy_pct IS NOT NULL
                        )
                        SELECT c.classification, a.report_month,
                               AVG(a.accuracy_pct) AS average_accuracy
                        FROM selected_accuracy a
                        JOIN external_classification c
                          ON c.project_id = a.project_id
                         AND COALESCE(c.site, '') = COALESCE(a.site, '')
                         AND c.report_month = a.report_month
                         AND c.biller_key = a.biller_key
                        WHERE c.classification IS NOT NULL
                        GROUP BY c.classification, a.report_month
                        ORDER BY c.classification, a.report_month
                    """), {
                        "project_ids": project_ids,
                        "project_id": project_id,
                        "site": site,
                        "year": year,
                        "source_type": source_type,
                    }).mappings().all()
                    for row in result:
                        monthly_averages.setdefault(row["classification"], {})[
                            int(row["report_month"])
                        ] = float(row["average_accuracy"]) if row["average_accuracy"] is not None else None
        except SQLAlchemyError:
            db_status = "Connection error"

    classification_rows = [
        {"name": name, "values": monthly_averages.get(name, {})}
        for name in classification_names
    ]
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "biller_classification.html",
        projects=projects,
        project_id=project_id,
        selected_project=selected_project,
        site=site,
        sites=["Leyte", "Manila"],
        source_type=source_type,
        year=year,
        year_options=list(range(current_year - 2, current_year + 2)),
        months=months,
        classification_rows=classification_rows,
        db_status=db_status,
    )


@app.get("/accuracy-per-field")
def accuracy_per_field():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    site = request.args.get("site") or None
    if site not in (None, "Leyte", "Manila"):
        site = None
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_accessible_projects()
                project_id = resolve_project_selection(projects, project_id)
                if project_id is not None and not project_is_accessible(project_id):
                    abort(403)
                if project_id is not None:
                    # Derive the field list from the individual ZB/ZC columns
                    # actually present in imported EXTERNAL source_details.
                    # SAIA's field accuracy uses the project's audited denominator;
                    # other projects retain counts only until their own formula is confirmed.
                    rows = conn.execute(
                        text("""
                            WITH monthly_audited AS (
                                SELECT
                                    EXTRACT(MONTH FROM work_date)::INTEGER AS report_month,
                                    SUM(audited) AS audited_total
                                FROM daily_biller_accuracy
                                WHERE project_id = :project_id
                                  AND (CAST(:site AS VARCHAR) IS NULL OR site = CAST(:site AS VARCHAR))
                                  AND source_type = 'EXTERNAL'
                                  AND EXTRACT(YEAR FROM work_date) = :year
                                GROUP BY EXTRACT(MONTH FROM work_date)
                            ),
                            monthly_field_errors AS (
                                SELECT
                                    EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                    kv.key AS field_name,
                                    SUM(
                                        CASE
                                            WHEN jsonb_typeof(kv.value) = 'number'
                                                THEN (kv.value #>> '{}')::NUMERIC
                                            WHEN jsonb_typeof(kv.value) = 'string'
                                                 AND (kv.value #>> '{}') ~ '^[0-9]+([.][0-9]+)?$'
                                                THEN (kv.value #>> '{}')::NUMERIC
                                            ELSE 0
                                        END
                                    ) AS error_count
                                FROM daily_biller_accuracy d
                                CROSS JOIN LATERAL jsonb_each(d.source_details) AS kv(key, value)
                                WHERE d.project_id = :project_id
                                  AND (CAST(:site AS VARCHAR) IS NULL OR d.site = CAST(:site AS VARCHAR))
                                  AND d.source_type = 'EXTERNAL'
                                  AND EXTRACT(YEAR FROM d.work_date) = :year
                                  AND regexp_replace(lower(kv.key), '[^a-z0-9]', '', 'g') ~ '^(zb|zc)[0-9]+'
                                GROUP BY EXTRACT(MONTH FROM d.work_date), kv.key
                            )
                            SELECT
                                f.report_month,
                                f.field_name,
                                f.error_count,
                                a.audited_total,
                                CASE
                                    WHEN :is_saia AND a.audited_total > 0
                                        THEN ((a.audited_total - f.error_count) / a.audited_total) * 100
                                    ELSE NULL
                                END AS field_accuracy
                            FROM monthly_field_errors f
                            LEFT JOIN monthly_audited a
                              ON a.report_month = f.report_month
                            ORDER BY f.field_name, f.report_month
                        """),
                        {
                            "project_id": project_id,
                            "year": year,
                            "site": site,
                            "is_saia": bool(next(
                                (str(p["name"]).strip().upper() == "SAIA" for p in projects if p["id"] == project_id),
                                False
                            )),
                        },
                    ).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    field_names = sorted({r["field_name"] for r in rows})
    return render_template(
        "accuracy_per_field.html",
        year=year,
        project_id=project_id,
        site=site,
        sites=["Leyte", "Manila"],
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        field_names=field_names,
        db_status=db_status,
    )

# Daily source imports are stored independently for INTERNAL and EXTERNAL.
# This additive table does not alter or delete existing monthly/history tables.
def ensure_daily_table(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            billed_processed NUMERIC(14,2) NOT NULL,
            audited NUMERIC(14,2) NOT NULL,
            error_count NUMERIC(14,2) NOT NULL,
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date)
        )
    """))
    # New per-biller table is additive: existing daily_accuracy rows remain intact.
    # Monthly reporting prefers biller-level rows for a date, falling back to legacy rows
    # only when that source/date has no biller-level imports.
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_biller_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            biller_name VARCHAR(120) NOT NULL,
            billed_processed NUMERIC(14,2),
            audited NUMERIC(14,2),
            error_count NUMERIC(14,2),
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date, biller_name)
        )
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ADD COLUMN IF NOT EXISTS source_details JSONB NOT NULL DEFAULT '{}'::jsonb
    """))
    conn.execute(text("""
        ALTER TABLE daily_accuracy ADD COLUMN IF NOT EXISTS site VARCHAR(20)
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy ADD COLUMN IF NOT EXISTS site VARCHAR(20)
    """))
    # Backfill from workbook SITE metadata only; records without a source value remain NULL.
    conn.execute(text("""
        UPDATE daily_biller_accuracy
        SET site = CASE
            WHEN lower(btrim(source_details ->> 'SITE')) IN ('leyte','manila')
                THEN initcap(lower(btrim(source_details ->> 'SITE')))
            ELSE site
        END
        WHERE site IS NULL AND source_details ? 'SITE'
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        DROP CONSTRAINT IF EXISTS daily_biller_accuracy_project_id_source_type_work_date_biller_name_key
    """))
    conn.execute(text("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_daily_biller_accuracy_site
        ON daily_biller_accuracy(project_id, source_type, work_date, biller_name, site)
    """))
    conn.execute(text("""
        ALTER TABLE daily_accuracy
        DROP CONSTRAINT IF EXISTS daily_accuracy_project_id_source_type_work_date_key
    """))
    conn.execute(text("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_daily_accuracy_site
        ON daily_accuracy(project_id, source_type, work_date, site)
    """))
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ADD COLUMN IF NOT EXISTS accuracy_pct NUMERIC(9,4),
        ADD COLUMN IF NOT EXISTS accuracy_woc_pct NUMERIC(9,4),
        ADD COLUMN IF NOT EXISTS source_details JSONB NOT NULL DEFAULT '{}'::jsonb
    """))
    # Blank source values are valid: preserve the row and store NULL, never calculate a substitute.
    # Relaxing NOT NULL is additive and preserves every existing imported record.
    conn.execute(text("""
        ALTER TABLE daily_biller_accuracy
        ALTER COLUMN billed_processed DROP NOT NULL,
        ALTER COLUMN audited DROP NOT NULL,
        ALTER COLUMN error_count DROP NOT NULL
    """))
    # Project-wide ACT External rows are stored separately from individual biller rows.
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_project_accuracy (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT NOT NULL REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            work_date DATE NOT NULL,
            site VARCHAR(20) NOT NULL,
            billed_processed NUMERIC(14,2),
            audited NUMERIC(14,2),
            error_count NUMERIC(14,2),
            disputes NUMERIC(14,2),
            accuracy_pct NUMERIC(9,4),
            accuracy_woc_pct NUMERIC(9,4),
            source_details JSONB NOT NULL DEFAULT '{}'::jsonb,
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date, site)
        )
    """))
    conn.execute(text("ALTER TABLE daily_project_accuracy ADD COLUMN IF NOT EXISTS disputes NUMERIC(14,2)"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_import_history (
            id BIGSERIAL PRIMARY KEY,
            project_id BIGINT REFERENCES projects(id),
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            source_file VARCHAR(255) NOT NULL,
            rows_read INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            status VARCHAR(20) NOT NULL,
            notes TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("ALTER TABLE daily_import_history ADD COLUMN IF NOT EXISTS project_id BIGINT REFERENCES projects(id)"))


HEADER_ALIASES = {}

INTERNAL_DETAIL_EXCLUSIONS = {
    "date", "name", "user", "billsprocessed", "audited", "error", "accuracy",
}
EXTERNAL_DETAIL_EXCLUSIONS = {
    "fields", "errorcategory", "rootcause", "date", "name", "user",
    "billsprocessed", "audited", "error", "perauditedaccuracy",
    "perauditedaccuracywoc",
}


def normalized_header(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").strip().lower())


def parse_work_date(value):
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (int, float)):
        from openpyxl.utils.datetime import from_excel
        return from_excel(value).date().isoformat()
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Missing DATE")
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%m/%d/%y", "%d/%m/%Y", "%d-%b-%Y", "%b %d, %Y"):
        try:
            return datetime.strptime(raw, fmt).date().isoformat()
        except ValueError:
            continue
    raise ValueError(f"Unrecognized DATE: {raw}")


def parse_number(value, label, non_numeric_as_blank=False):
    if value is None or str(value).strip() == "":
        return None
    try:
        number = float(str(value).replace(",", "").replace("%", "").strip())
    except (TypeError, ValueError):
        if non_numeric_as_blank:
            return None
        raise ValueError(f"{label} must be numeric")
    if number < 0:
        raise ValueError(f"{label} cannot be negative")
    # Source zeroes represent blank/unreported values in imported workbooks.
    return None if number == 0 else number


def is_zero_import_value(value):
    """True for numeric zero values (including numeric strings and 0%)."""
    if value is None or isinstance(value, bool):
        return False
    try:
        return float(str(value).replace(",", "").replace("%", "").strip()) == 0
    except (TypeError, ValueError):
        return False


def read_ods_stream(raw):
    """Read every ODS worksheet so imports can locate the actual data sheet."""
    table_ns = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}"
    office_ns = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
    text_ns = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"
    cell_tags = {table_ns + "table-cell", table_ns + "covered-table-cell"}
    try:
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            root = ET.fromstring(archive.read("content.xml"))
    except (zipfile.BadZipFile, KeyError, ET.ParseError, ValueError) as exc:
        raise ValueError(f"Unable to read ODS workbook: {exc}")

    sheets = []
    spreadsheet = root.find(office_ns + "body")
    spreadsheet = spreadsheet.find(office_ns + "spreadsheet") if spreadsheet is not None else None
    if spreadsheet is None:
        raise ValueError("Workbook has no worksheets or data")

    for table in spreadsheet.findall(table_ns + "table"):
        sheet_name = table.get(table_ns + "name", f"Sheet {len(sheets) + 1}")
        table_rows = []
        for row in table.findall(table_ns + "table-row"):
            values = []
            for cell in list(row):
                if cell.tag not in cell_tags:
                    continue
                repeat = int(cell.get(table_ns + "number-columns-repeated", "1") or "1")
                repeat = max(1, min(repeat, 1000))
                value_type = cell.get(office_ns + "value-type", "")
                value = cell.get(office_ns + "value")
                if value_type in ("float", "currency", "percentage") and value is not None:
                    try:
                        number = float(value)
                        value = int(number) if number.is_integer() else number
                    except ValueError:
                        pass
                elif value_type == "boolean":
                    value = cell.get(office_ns + "boolean-value") == "true"
                elif value_type == "date":
                    value = cell.get(office_ns + "date-value") or value
                elif value_type in ("string", "") or value is None:
                    paragraphs = ["".join(p.itertext()) for p in cell.iter(text_ns + "p")]
                    text_value = "\n".join(paragraphs).strip()
                    value = text_value if text_value else value
                values.extend([value] * repeat)
            row_repeat = int(row.get(table_ns + "number-rows-repeated", "1") or "1")
            table_rows.extend([values] * max(1, min(row_repeat, 1000)))
        sheets.append((sheet_name, table_rows))
    if not sheets:
        raise ValueError("Workbook has no worksheets or data")
    return sheets


def read_workbook_rows(file_storage, source_type=None, selected_project=None):
    filename = (file_storage.filename or "").lower()
    raw = file_storage.read()
    tables = []
    if filename.endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(BytesIO(raw), read_only=True, data_only=True)
        if not wb.worksheets:
            raise ValueError("Workbook has no worksheets")
        for ws in wb.worksheets:
            tables.append((ws.title, list(ws.iter_rows(values_only=True))))
        wb.close()
    elif filename.endswith(".ods"):
        tables.extend(read_ods_stream(raw))
    else:
        raise ValueError("Only .xlsx and .ods files are supported.")

    project_wide_act = (
        str(source_type or "").upper() == "EXTERNAL"
        and normalized_header(selected_project) == "act"
    )

    def header_score(row):
        found = {normalized_header(value) for value in row if value is not None}
        required = {"date", "billsprocessed", "audited", "error", "site"}
        if str(source_type or "").upper() == "INTERNAL":
            required.add("accuracy")
            biller_present = "user" in found or "name" in found
            return len(required.intersection(found)) + int(biller_present), len(required) + 1
        if project_wide_act:
            required.update({"perauditedaccuracy", "perauditedaccuracywoc"})
            return len(required.intersection(found)), len(required)
        required.update({"perauditedaccuracy", "perauditedaccuracywoc"})
        biller_present = "user" in found or "name" in found
        return len(required.intersection(found)) + int(biller_present), len(required) + 1

    # Workbooks may have a cover/instructions sheet or title rows above the
    # actual column headings. Locate the worksheet and row containing the
    # expected import headers instead of assuming the active sheet's first row.
    best = None
    for sheet_name, table_rows in tables:
        for row_index, candidate in enumerate(table_rows[:30]):
            score, maximum = header_score(candidate or [])
            if best is None or score > best["score"]:
                best = {
                    "score": score,
                    "maximum": maximum,
                    "sheet": sheet_name,
                    "rows": table_rows,
                    "header_index": row_index,
                }
            if score == maximum:
                break

    if best and best["score"] >= min(4, best["maximum"]):
        header_index = best["header_index"]
        headers = best["rows"][header_index]
        rows = best["rows"][header_index + 1:]
    else:
        # Preserve the existing validation message when no recognizable
        # header row is present.
        headers, rows = tables[0][1][0], tables[0][1][1:]

    if not headers:
        raise ValueError("The workbook does not contain a recognizable header row. Check the selected worksheet.")
    return list(headers), rows

def parse_daily_workbook(file_storage, source_type, selected_project):
    headers, data_rows = read_workbook_rows(file_storage, source_type, selected_project)
    positions = {}
    for i, heading in enumerate(headers):
        key = normalized_header(heading)
        if key and key not in positions:
            positions[key] = i

    def find(*names):
        for name in names:
            if normalized_header(name) in positions:
                return positions[normalized_header(name)]
        return None

    date_i, billed_i, audited_i, error_i = (
        find("DATE"), find("BILLS PROCESSED"), find("AUDITED"), find("ERROR")
    )
    site_i = find("SITE")
    dispute_i = find("DISPUTE - WOC", "DISPUTE WOC")
    user_i, name_i = find("USER"), find("NAME")
    biller_i = user_i if user_i is not None else name_i
    project_wide_act = source_type == "EXTERNAL" and normalized_header(selected_project) == "act"
    if source_type == "INTERNAL":
        accuracy_i = find("ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "ACCURACY": accuracy_i}
        excluded = INTERNAL_DETAIL_EXCLUSIONS
    else:
        accuracy_i = find("PER AUDITED ACCURACY")
        accuracy_woc_i = find("PER AUDITED ACCURACY - WOC")
        required = {"DATE": date_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i,
                    "PER AUDITED ACCURACY": accuracy_i,
                    "PER AUDITED ACCURACY - WOC": accuracy_woc_i}
        if not project_wide_act:
            required["USER or NAME"] = biller_i
        excluded = EXTERNAL_DETAIL_EXCLUSIONS
    if site_i is None:
        required["SITE"] = None
    missing = [k for k,v in required.items() if v is None]
    if missing:
        raise ValueError(f"{source_type} workbook is missing required column(s): "+", ".join(missing))

    def value_at(row, idx):
        return row[idx] if idx is not None and idx < len(row) else None

    parsed, errors = [], []
    for row_no,row in enumerate(data_rows,start=2):
        if not row or all(v is None or str(v).strip()=="" for v in row):
            continue
        try:
            biller = str(value_at(row,biller_i) or "").strip() if biller_i is not None else ""
            if not project_wide_act and not biller:
                continue
            display_name = str(value_at(row,name_i) or "").strip() if name_i is not None else biller
            site_value = str(value_at(row, site_i) or "").strip()
            if site_value.casefold() not in ("leyte", "manila"):
                raise ValueError(f"SITE must be Leyte or Manila (found: {site_value or 'blank'})")
            site_value = "Leyte" if site_value.casefold() == "leyte" else "Manila"
            details={}
            if display_name:
                details["Biller Display Name"] = display_name
            details["SITE"] = site_value
            classification_value = str(value_at(row, find("BILLER CLASSIFICATION")) or "").strip() if source_type == "EXTERNAL" else None
            if project_wide_act:
                # ACT field-error columns begin at Excel column S (1-based).
                details["_ACT_FIELD_COLUMNS"] = [
                    str(heading).strip()[:120]
                    for idx, heading in enumerate(headers)
                    if idx >= 18 and str(heading or "").strip()
                ]
            for idx,heading in enumerate(headers):
                key=normalized_header(heading)
                if not key or key in excluded or idx>=len(row):
                    continue
                v=row[idx]
                if v is None or str(v).strip()=="" or is_zero_import_value(v):
                    continue
                if isinstance(v,(datetime,date)):
                    v=v.isoformat()
                elif not isinstance(v,(str,int,float,bool)):
                    v=str(v)
                details[str(heading).strip()[:120]]=v
            if source_type == "EXTERNAL":
                details["BILLER CLASSIFICATION"] = classification_value
            accuracy=parse_number(value_at(row,accuracy_i),"Source Accuracy")
            accuracy_woc = None
            if source_type == "EXTERNAL":
                accuracy_woc = parse_number(value_at(row,accuracy_woc_i),"Source Accuracy - WOC")
            if accuracy is not None and accuracy>100:
                raise ValueError("Source Accuracy cannot exceed 100")
            if accuracy_woc is not None and accuracy_woc>100:
                raise ValueError("Source Accuracy - WOC cannot exceed 100")
            parsed.append({
                "biller_name":(biller[:120] if biller else None),"display_name":display_name[:120],
                "project":selected_project,"site":site_value,"work_date":parse_work_date(value_at(row,date_i)),
                "billed_processed":parse_number(
                    value_at(row,billed_i),"BILLS PROCESSED",non_numeric_as_blank=True
                ),
                "audited":parse_number(
                    value_at(row,audited_i),"AUDITED",non_numeric_as_blank=True
                ),
                "error_count":parse_number(value_at(row,error_i),"ERROR"),
                "disputes":parse_number(value_at(row,dispute_i),"DISPUTE - WOC") if source_type == "EXTERNAL" else None,
                "accuracy_pct":accuracy,"accuracy_woc_pct":accuracy_woc,
                "source_details":details,"row_number":row_no,
            })
        except (ValueError,IndexError) as exc:
            errors.append(f"Row {row_no}: {exc}")
    if not parsed and not errors:
        raise ValueError("No biller data rows found below the headers")
    if errors:
        raise ValueError(" | ".join(errors[:10]))
    if len(parsed)>10000:
        raise ValueError("Maximum 10,000 biller rows per upload")
    return parsed


@app.route("/upload/<source_type>", methods=["GET", "POST"])
def daily_upload(source_type):
    source_type=source_type.upper()
    if source_type not in ("INTERNAL","EXTERNAL"):
        return "Not found",404
    if not engine:
        flash("Database is not configured.","error")
        return render_template("daily_upload.html",source_type=source_type,db_status="Not configured",preview=None,projects=[])
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            projects=get_accessible_projects()
    except SQLAlchemyError:
        flash("Unable to connect to the database.","error")
        return render_template("daily_upload.html",source_type=source_type,db_status="Connection error",preview=None,projects=[])
    if request.method=="POST":
        upload=request.files.get("workbook")
        project_id=request.form.get("project_id",type=int)
        project=next((p for p in projects if p["id"]==project_id),None)
        if not upload or not upload.filename:
            flash("Choose an .xlsx or .ods workbook first.","error")
        elif not upload.filename.lower().endswith((".xlsx",".ods")):
            flash("Only .xlsx and .ods files are supported.","error")
        elif not project:
            flash("Select the project before uploading.","error")
        else:
            try:
                rows=parse_daily_workbook(upload,source_type,project["name"])
                for row in rows:
                    row["project_id"]=project["id"]
                # Keep only the latest unconfirmed preview per user/source.
                # Repeated uploads must not accumulate large parsed workbooks in RAM.
                for old_token, old_pending in list(PENDING_IMPORTS.items()):
                    if (old_pending.get("user_id") == g.user["id"]
                            and old_pending.get("source_type") == source_type):
                        PENDING_IMPORTS.pop(old_token, None)
                token=secrets.token_urlsafe(24)
                PENDING_IMPORTS[token]={"source_type":source_type,"rows":rows,
                    "filename":upload.filename[:255],"project_id":project["id"],"project_name":project["name"],"user_id":g.user["id"]}
                session[f"daily_preview_token_{source_type}"]=token
                record_label = "project-wide record(s)" if source_type == "EXTERNAL" and project["name"].strip().upper() == "ACT" else "biller record(s)"
                flash(f"Validated {len(rows)} {source_type} {record_label} for {project['name']}. Review before importing.","success")
            except Exception as exc:
                flash(str(exc),"error")
    token=session.get(f"daily_preview_token_{source_type}")
    pending=PENDING_IMPORTS.get(token) if token else None
    return render_template("daily_upload.html",source_type=source_type,db_status="Connected",
        preview=pending["rows"][:25] if pending else None,
        preview_count=len(pending["rows"]) if pending else 0,
        filename=pending["filename"] if pending else None,projects=projects,
        selected_project_id=pending["project_id"] if pending else None)


@app.post("/upload/<source_type>/confirm")
def confirm_daily_upload(source_type):
    source_type=source_type.upper()
    if source_type not in ("INTERNAL","EXTERNAL"):
        return "Not found",404
    token=session.get(f"daily_preview_token_{source_type}")
    pending=PENDING_IMPORTS.get(token) if token else None
    if not pending or pending["source_type"]!=source_type or pending.get("user_id")!=g.user["id"] or not project_is_accessible(pending.get("project_id")):
        flash("Preview expired. Please upload the workbook again.","error")
        return redirect(url_for("daily_upload",source_type=source_type))
    rows,filename=pending["rows"],pending["filename"]
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            for row in rows:
                if source_type == "EXTERNAL" and row["project"].strip().upper() == "ACT" and not row["biller_name"]:
                    conn.execute(text("""
                        INSERT INTO daily_project_accuracy
                          (project_id,source_type,site,work_date,billed_processed,audited,error_count,disputes,
                           accuracy_pct,accuracy_woc_pct,source_details,source_file)
                        VALUES (:project_id,:source_type,:site,:work_date,:billed_processed,:audited,
                           :error_count,:disputes,:accuracy_pct,:accuracy_woc_pct,CAST(:source_details AS JSONB),:source_file)
                        ON CONFLICT (project_id,source_type,work_date,site)
                        DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                          audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,disputes=EXCLUDED.disputes,
                          accuracy_pct=EXCLUDED.accuracy_pct,accuracy_woc_pct=EXCLUDED.accuracy_woc_pct,
                          source_details=EXCLUDED.source_details,source_file=EXCLUDED.source_file,imported_at=NOW()
                    """),{**row,"source_type":source_type,
                        "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                        "source_file":filename})
                    continue
                conn.execute(text("""
                    INSERT INTO daily_biller_accuracy
                      (project_id,source_type,site,work_date,biller_name,billed_processed,
                       audited,error_count,accuracy_pct,accuracy_woc_pct,source_details,source_file)
                    VALUES
                      (:project_id,:source_type,:site,:work_date,:biller_name,:billed_processed,
                       :audited,:error_count,:accuracy_pct,:accuracy_woc_pct,CAST(:source_details AS JSONB),:source_file)
                    ON CONFLICT (project_id,source_type,work_date,biller_name,site)
                    DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                      audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,
                      accuracy_pct=EXCLUDED.accuracy_pct,
                      accuracy_woc_pct=EXCLUDED.accuracy_woc_pct,
                      source_details=EXCLUDED.source_details,
                      source_file=EXCLUDED.source_file,imported_at=NOW()
                """),{**row,"source_type":source_type,
                    "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                    "source_file":filename})
            conn.execute(text("""
                INSERT INTO daily_import_history
                  (project_id,source_type,source_file,rows_read,rows_imported,status,notes)
                VALUES (:project_id,:source_type,:source_file,:rows_read,:rows_imported,'SUCCESS',
                  'Stored exact source accuracy and individual workbook columns with conflict-safe biller/date upsert')
            """),{"project_id":pending["project_id"],"source_type":source_type,"source_file":filename,
                  "rows_read":len(rows),"rows_imported":len(rows)})
        PENDING_IMPORTS.pop(token,None)
        session.pop(f"daily_preview_token_{source_type}",None)
        record_label = "project-wide" if source_type == "EXTERNAL" and pending.get("project_name","").upper() == "ACT" else "biller"
        flash(f"Successfully imported {len(rows)} {source_type} {record_label} record(s). Other billers, dates, and existing history were preserved.","success")
    except SQLAlchemyError:
        flash("Import failed. No partial changes were committed. Existing records were not deleted.","error")
    return redirect(url_for("daily_upload",source_type=source_type))


@app.get("/import-history")
def daily_import_history():
    db_status = "Connected" if engine else "Not configured"
    history = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                history = conn.execute(text("""
                    SELECT source_type, source_file, rows_read, rows_imported, status, created_at
                    FROM daily_import_history h
                    WHERE (:is_admin OR EXISTS (
                        SELECT 1 FROM user_project_assignments a
                        WHERE a.user_id=:user_id AND a.project_id=h.project_id
                    ))
                    ORDER BY created_at DESC LIMIT 100
                """), {"is_admin":g.user["role"]=="admin","user_id":g.user["id"]}).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    return render_template("import_history.html", history=history, db_status=db_status)



@app.get("/health")
def health():
    if not engine:
        return {"status": "ok", "database": "not_configured"}, 200
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"status": "ok", "database": "connected"}, 200
    except SQLAlchemyError:
        return {"status": "degraded", "database": "unavailable"}, 503




# Additional Instructions / Announcements
def ensure_notification_tables(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS announcements (
            id BIGSERIAL PRIMARY KEY, title VARCHAR(180) NOT NULL, body TEXT NOT NULL,
            priority VARCHAR(12) NOT NULL DEFAULT 'NORMAL' CHECK (priority IN ('NORMAL','IMPORTANT','URGENT')),
            audience VARCHAR(12) NOT NULL CHECK (audience IN ('ALL','PROJECT','SITE','BILLER')),
            project_id BIGINT REFERENCES projects(id), site VARCHAR(20), biller_username VARCHAR(120),
            expires_at DATE, is_archived BOOLEAN NOT NULL DEFAULT FALSE,
            created_by BIGINT REFERENCES app_users(id) ON DELETE SET NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_data BYTEA"))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_mime VARCHAR(80)"))
    conn.execute(text("ALTER TABLE announcements ADD COLUMN IF NOT EXISTS attachment_name VARCHAR(255)"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS announcement_reads (
            announcement_id BIGINT NOT NULL REFERENCES announcements(id) ON DELETE CASCADE,
            user_id BIGINT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
            read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY (announcement_id,user_id)
        )
    """))
    conn.execute(text("CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(is_archived,expires_at,created_at DESC)"))


def _qc_announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND EXISTS (SELECT 1 FROM app_users author WHERE author.id=a.created_by AND author.role IN ('admin','qc'))
    """


def _supervisor_announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND EXISTS (SELECT 1 FROM app_users author WHERE author.id=a.created_by AND author.role IN ('admin','qc'))
      AND (a.project_id IS NULL OR EXISTS (
        SELECT 1 FROM user_project_assignments up
        WHERE up.user_id=:uid AND up.project_id=a.project_id
      ))
    """


def _announcement_visible_sql():
    return """
      a.is_archived=FALSE AND (a.expires_at IS NULL OR a.expires_at >= CURRENT_DATE)
      AND (
        a.audience='ALL'
        OR (a.audience='BILLER' AND lower(a.biller_username)=lower(:username) AND (a.project_id IS NULL OR EXISTS (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)) AND (a.site IS NULL OR a.site=:site))
        OR (a.audience='SITE' AND a.site=:site AND
            (a.project_id IS NULL OR EXISTS (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)))
        OR (a.audience='PROJECT' AND EXISTS
            (SELECT 1 FROM user_project_assignments up WHERE up.user_id=:uid AND up.project_id=a.project_id)
            AND (a.site IS NULL OR a.site=:site))
      )
    """


@app.context_processor
def notification_context():
    user=getattr(g,"user",None)
    unread_notifications=0
    if user and user["role"] in ("biller","qc","supervisor") and engine:
        try:
            with engine.begin() as conn:
                ensure_auth_tables(conn)
                ensure_notification_tables(conn)
                visibility=(_announcement_visible_sql() if user["role"]=="biller" else _supervisor_announcement_visible_sql() if user["role"]=="supervisor" else _qc_announcement_visible_sql())
                params={"uid":user["id"]}
                if user["role"]=="biller":
                    params.update({"username":user["biller_username"],"site":user["assigned_site"]})
                unread_notifications=conn.execute(text("""
                    SELECT COUNT(*) FROM announcements a
                    WHERE """ + visibility + """
                    AND NOT EXISTS (SELECT 1 FROM announcement_reads r
                                    WHERE r.announcement_id=a.id AND r.user_id=:uid)
                """),params).scalar_one()
        except SQLAlchemyError:
            unread_notifications=0
    return {"unread_notifications":unread_notifications}


def _announcement_attachment():
    upload=request.files.get("attachment")
    if not upload or not upload.filename:
        return None
    filename=os.path.basename(upload.filename).replace("\x00","").strip()
    raw=upload.read()
    if not raw:
        return None
    if len(raw)>5*1024*1024:
        raise ValueError("Image attachment must be 5 MB or smaller.")
    signatures={
        "image/png": raw.startswith(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg": raw.startswith(b"\xff\xd8\xff"),
        "image/gif": raw.startswith((b"GIF87a",b"GIF89a")),
        "image/webp": len(raw)>=12 and raw[:4]==b"RIFF" and raw[8:12]==b"WEBP",
    }
    mime=(upload.mimetype or "").lower()
    if mime not in signatures or not signatures[mime]:
        raise ValueError("Attach a valid PNG, JPG, GIF, or WEBP image.")
    return {"attachment_data":raw,"attachment_mime":mime,"attachment_name":filename[:255]}


def _announcement_values():
    title=(request.form.get("title") or "").strip()
    body=(request.form.get("body") or "").strip()
    priority=(request.form.get("priority") or "NORMAL").upper()
    audience=(request.form.get("audience") or "PROJECT").upper()
    project_id=request.form.get("project_id",type=int)
    site=(request.form.get("site") or "").strip() or None
    biller_username=(request.form.get("biller_username") or "").strip() or None
    raw_expiry=(request.form.get("expires_at") or "").strip()
    try:
        expires_at=date.fromisoformat(raw_expiry) if raw_expiry else None
    except ValueError:
        raise ValueError("Invalid expiration date.")
    if not title or len(title)>180 or not body:
        raise ValueError("Enter an announcement title and instruction.")
    if priority not in ("NORMAL","IMPORTANT","URGENT") or audience not in ("ALL","PROJECT","SITE","BILLER"):
        raise ValueError("Invalid priority or audience.")
    if audience=="ALL" and g.user["role"]!="admin":
        raise ValueError("Only Admin can post to all billers.")
    if audience in ("PROJECT","SITE") and not project_id:
        raise ValueError("Select a project for this audience.")
    if audience=="BILLER" and not biller_username:
        raise ValueError("Enter the exact imported biller USERNAME.")
    if site not in (None,"Leyte","Manila"):
        raise ValueError("Select a valid site.")
    if g.user["role"]=="qc":
        allowed={int(p["id"]) for p in get_accessible_projects(g.user)}
        if audience=="ALL" or (audience in ("PROJECT","SITE","BILLER") and (not project_id or project_id not in allowed)):
            raise ValueError("QC can only post to assigned projects. Select one of your assigned projects.")
    return {"title":title,"body":body,"priority":priority,"audience":audience,
            "project_id":project_id if audience!="ALL" else None,"site":site,
            "biller_username":biller_username if audience=="BILLER" else None,
            "expires_at":expires_at}


@app.route("/announcements",methods=["GET","POST"])
@staff_required
def announcements():
    if request.method=="POST":
        try:
            values=_announcement_values()
            attachment=_announcement_attachment()
            with engine.begin() as conn:
                ensure_notification_tables(conn)
                conn.execute(text("""INSERT INTO announcements
                  (title,body,priority,audience,project_id,site,biller_username,expires_at,created_by,
                   attachment_data,attachment_mime,attachment_name)
                  VALUES(:title,:body,:priority,:audience,:project_id,:site,:biller_username,:expires_at,:created_by,
                   :attachment_data,:attachment_mime,:attachment_name)"""),
                  {**values,**(attachment or {"attachment_data":None,"attachment_mime":None,"attachment_name":None}),
                   "created_by":g.user["id"]})
            flash("Announcement posted successfully.","success")
            return redirect(url_for("announcements"))
        except ValueError as exc:
            flash(str(exc),"error")
    with engine.begin() as conn:
        ensure_notification_tables(conn)
    return render_template("announcements.html",projects=get_accessible_projects(g.user),db_status="Connected")


@app.get("/announcement-history")
@admin_required
def admin_announcement_history():
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        rows=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name,u.role author_role
          FROM announcements a LEFT JOIN projects p ON p.id=a.project_id
          LEFT JOIN app_users u ON u.id=a.created_by
          WHERE u.role IN ('admin','qc')
          ORDER BY a.is_archived,a.created_at DESC LIMIT 500""")).mappings().all()
    return render_template("admin_announcement_history.html",announcements=rows,db_status="Connected")


@app.route("/announcements/<int:announcement_id>/edit",methods=["GET","POST"])
@staff_required
def edit_announcement(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        item=conn.execute(text("""SELECT * FROM announcements WHERE id=:id AND
          (:admin OR created_by=:uid OR project_id IN (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
          {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]}).mappings().first()
    if not item: abort(404)
    if request.method=="POST":
        try:
            values=_announcement_values()
            attachment=_announcement_attachment()
            with engine.begin() as conn:
                if attachment:
                    conn.execute(text("""UPDATE announcements SET title=:title,body=:body,priority=:priority,
                      audience=:audience,project_id=:project_id,site=:site,biller_username=:biller_username,
                      expires_at=:expires_at,attachment_data=:attachment_data,attachment_mime=:attachment_mime,
                      attachment_name=:attachment_name,updated_at=NOW() WHERE id=:id"""),
                      {**values,**attachment,"id":announcement_id})
                else:
                    conn.execute(text("""UPDATE announcements SET title=:title,body=:body,priority=:priority,
                      audience=:audience,project_id=:project_id,site=:site,biller_username=:biller_username,
                      expires_at=:expires_at,updated_at=NOW() WHERE id=:id"""),{**values,"id":announcement_id})
            flash("Announcement updated.","success")
            return redirect(url_for("announcements"))
        except ValueError as exc:
            flash(str(exc),"error")
    return render_template("announcement_form.html",item=item,projects=get_accessible_projects(g.user),db_status="Connected")


@app.post("/announcements/<int:announcement_id>/archive")
@staff_required
def archive_announcement(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        result=conn.execute(text("""UPDATE announcements SET is_archived=TRUE,updated_at=NOW()
          WHERE id=:id AND (:admin OR created_by=:uid OR project_id IN
            (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
          {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]})
        if not result.rowcount: abort(404)
    flash("Announcement archived. Read history is preserved.","success")
    return redirect(url_for("announcements"))


@app.get("/notifications")
def my_notifications():
    if g.user["role"] not in ("biller","qc","supervisor"): abort(403)
    visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
    params={"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        rows=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name,
          (r.read_at IS NOT NULL) is_read FROM announcements a
          LEFT JOIN projects p ON p.id=a.project_id LEFT JOIN app_users u ON u.id=a.created_by
          LEFT JOIN announcement_reads r ON r.announcement_id=a.id AND r.user_id=:uid
          WHERE """ + visibility + """ ORDER BY a.created_at DESC"""),params).mappings().all()
    return render_template("my_notifications.html",notifications=rows,db_status="Connected")


@app.get("/notifications/<int:announcement_id>")
def notification_detail(announcement_id):
    if g.user["role"] not in ("biller","qc","supervisor"): abort(403)
    visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
    params={"id":announcement_id,"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        item=conn.execute(text("""SELECT a.*,p.name project_name,u.full_name author_name
          FROM announcements a LEFT JOIN projects p ON p.id=a.project_id
          LEFT JOIN app_users u ON u.id=a.created_by
          WHERE a.id=:id AND """ + visibility),params).mappings().first()
        if not item: abort(404)
        conn.execute(text("""INSERT INTO announcement_reads(announcement_id,user_id)
          VALUES(:aid,:uid) ON CONFLICT(announcement_id,user_id) DO NOTHING"""),
          {"aid":announcement_id,"uid":g.user["id"]})
    return render_template("notification_detail.html",item=item,db_status="Connected")


@app.get("/announcements/<int:announcement_id>/attachment")
def announcement_attachment(announcement_id):
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        if g.user["role"] in ("biller","qc","supervisor"):
            visibility=(_announcement_visible_sql() if g.user["role"]=="biller" else _supervisor_announcement_visible_sql() if g.user["role"]=="supervisor" else _qc_announcement_visible_sql())
            params={"id":announcement_id,"uid":g.user["id"]}
            if g.user["role"]=="biller":
                params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
            row=conn.execute(text("""SELECT a.attachment_data,a.attachment_mime,a.attachment_name
              FROM announcements a WHERE a.id=:id AND """ + visibility),params).mappings().first()
        else:
            row=conn.execute(text("""SELECT a.attachment_data,a.attachment_mime,a.attachment_name
              FROM announcements a WHERE a.id=:id AND
              (:admin OR a.created_by=:uid OR a.project_id IN
                (SELECT project_id FROM user_project_assignments WHERE user_id=:uid))"""),
              {"id":announcement_id,"admin":g.user["role"]=="admin","uid":g.user["id"]}).mappings().first()
    if not row or not row["attachment_data"]: abort(404)
    return send_file(BytesIO(bytes(row["attachment_data"])),mimetype=row["attachment_mime"],
                     download_name=row["attachment_name"] or "announcement-image",as_attachment=False,
                     max_age=300)


@app.post("/notifications/<int:announcement_id>/read")
def mark_notification_read(announcement_id):
    if g.user["role"] not in ("biller","qc"): abort(403)
    visibility=_announcement_visible_sql() if g.user["role"]=="biller" else _qc_announcement_visible_sql()
    params={"id":announcement_id,"uid":g.user["id"]}
    if g.user["role"]=="biller":
        params.update({"username":g.user["biller_username"],"site":g.user["assigned_site"]})
    with engine.begin() as conn:
        ensure_notification_tables(conn)
        visible=conn.execute(text("SELECT a.id FROM announcements a WHERE a.id=:id AND " + visibility),
          params).scalar_one_or_none()
        if not visible: abort(404)
        conn.execute(text("""INSERT INTO announcement_reads(announcement_id,user_id) VALUES(:aid,:uid)
          ON CONFLICT(announcement_id,user_id) DO NOTHING"""),{"aid":announcement_id,"uid":g.user["id"]})
    return redirect(url_for("my_notifications"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)
