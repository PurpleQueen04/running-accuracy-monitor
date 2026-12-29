import os
from datetime import datetime, date
import json
import re
import secrets
from io import BytesIO
from flask import Flask, render_template, request, session, redirect, url_for, flash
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


def get_projects():
    if not engine:
        return []
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT id, name FROM projects WHERE is_active = TRUE ORDER BY name")
        ).mappings().all()


def get_monthly_rows(project_id, year):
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
            WHERE report_year = :year AND project_id = :project_id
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
               (
                   SELECT SUM((kv.value #>> '{}')::NUMERIC)
                   FROM daily_biller_accuracy db
                   CROSS JOIN LATERAL jsonb_each(db.source_details) AS kv(key, value)
                   WHERE db.project_id = :project_id
                     AND db.source_type = 'EXTERNAL'
                     AND EXTRACT(YEAR FROM db.work_date) = :year
                     AND EXTRACT(MONTH FROM db.work_date) = k.report_month
                     AND jsonb_typeof(kv.value) = 'number'
                     AND regexp_replace(lower(kv.key), '[^a-z0-9]', '', 'g') = 'disputewoc'
               ) AS disputes,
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
        ORDER BY k.report_month
    """
    with engine.begin() as conn:
        ensure_daily_table(conn)
        return conn.execute(
            text(query), {"year": year, "project_id": project_id}
        ).mappings().all()


@app.get("/")
def dashboard():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_projects()
            rows = get_monthly_rows(project_id, year)
        except SQLAlchemyError:
            db_status = "Connection error"
    return render_template(
        "dashboard.html",
        year=year,
        project_id=project_id,
        projects=projects,
        rows=rows,
        db_status=db_status,
    )


@app.get("/running-accuracy")
def running_accuracy():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_projects()
            rows = get_monthly_rows(project_id, year)
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "running_accuracy.html",
        year=year,
        project_id=project_id,
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        db_status=db_status,
    )

 
@app.get("/accuracy-per-field")
def accuracy_per_field():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_projects()
                if project_id is not None:
                    # Individual ZB/ZC columns are retained in source_details
                    # during EXTERNAL imports. Aggregate those numeric values
                    # directly; never mix INTERNAL records into this report.
                    rows = conn.execute(
                        text("""
                            SELECT
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                kv.key AS field_name,
                                SUM(
                                    CASE
                                        WHEN jsonb_typeof(kv.value) = 'number'
                                            THEN (kv.value::text)::NUMERIC
                                        WHEN jsonb_typeof(kv.value) = 'string'
                                             AND (kv.value #>> '{}') ~ '^[0-9]+(\\.[0-9]+)?$'
                                            THEN (kv.value #>> '{}')::NUMERIC
                                        ELSE 0
                                    END
                                ) AS error_count
                            FROM daily_biller_accuracy d
                            CROSS JOIN LATERAL jsonb_each(d.source_details) AS kv(key, value)
                            WHERE d.project_id = :project_id
                              AND d.source_type = 'EXTERNAL'
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                              AND regexp_replace(kv.key, '[^A-Za-z0-9]', '', 'g') ~* '^(ZB|ZC)[0-9]+$'
                            GROUP BY EXTRACT(MONTH FROM d.work_date), kv.key
                            HAVING SUM(
                                CASE
                                    WHEN jsonb_typeof(kv.value) = 'number'
                                        THEN (kv.value::text)::NUMERIC
                                    WHEN jsonb_typeof(kv.value) = 'string'
                                         AND (kv.value #>> '{}') ~ '^[0-9]+(\\.[0-9]+)?$'
                                        THEN (kv.value #>> '{}')::NUMERIC
                                    ELSE 0
                                END
                            ) <> 0
                            ORDER BY kv.key, report_month
                        """),
                        {"project_id": project_id, "year": year},
                    ).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    field_names = sorted({r["field_name"] for r in rows})
    return render_template(
        "accuracy_per_field.html",
        year=year,
        project_id=project_id,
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
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_import_history (
            id BIGSERIAL PRIMARY KEY,
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            source_file VARCHAR(255) NOT NULL,
            rows_read INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            status VARCHAR(20) NOT NULL,
            notes TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))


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
    return number


def read_workbook_rows(file_storage):
    filename = (file_storage.filename or "").lower()
    raw = file_storage.read()
    if filename.endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(BytesIO(raw), read_only=True, data_only=True)
        if not wb.worksheets:
            raise ValueError("Workbook has no worksheets")
        ws = wb.active
        iterator = ws.iter_rows(values_only=True)
        headers = next(iterator, None)
        rows = list(iterator)
        wb.close()
    elif filename.endswith(".ods"):
        try:
            import pandas as pd
            frame = pd.read_excel(BytesIO(raw), engine="odf", header=None)
        except ImportError:
            raise ValueError("ODS support is not installed. Please contact the administrator.")
        except Exception as exc:
            raise ValueError(f"Unable to read ODS workbook: {exc}")
        if frame.empty:
            raise ValueError("Workbook has no worksheets or data")
        frame = frame.astype(object).where(pd.notna(frame), None)
        headers, rows = frame.iloc[0].tolist(), frame.iloc[1:].itertuples(index=False, name=None)
    else:
        raise ValueError("Only .xlsx and .ods files are supported.")
    if not headers:
        raise ValueError("The first row must contain column headers")
    return list(headers), rows


def parse_daily_workbook(file_storage, source_type, selected_project):
    headers, data_rows = read_workbook_rows(file_storage)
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
    user_i, name_i = find("USER"), find("NAME")
    biller_i = user_i if user_i is not None else name_i
    if source_type == "INTERNAL":
        accuracy_i = find("ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "ACCURACY": accuracy_i}
        excluded = INTERNAL_DETAIL_EXCLUSIONS
    else:
        accuracy_i = find("PER AUDITED ACCURACY")
        accuracy_woc_i = find("PER AUDITED ACCURACY - WOC")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i,
                    "PER AUDITED ACCURACY": accuracy_i,
                    "PER AUDITED ACCURACY - WOC": accuracy_woc_i}
        excluded = EXTERNAL_DETAIL_EXCLUSIONS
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
            biller = str(value_at(row,biller_i) or "").strip()
            if not biller:
                continue
            display_name = str(value_at(row,name_i) or "").strip() if name_i is not None else biller
            details={}
            details["Biller Display Name"] = display_name
            for idx,heading in enumerate(headers):
                key=normalized_header(heading)
                if not key or key in excluded or idx>=len(row):
                    continue
                v=row[idx]
                if v is None or str(v).strip()=="":
                    continue
                if isinstance(v,(datetime,date)):
                    v=v.isoformat()
                elif not isinstance(v,(str,int,float,bool)):
                    v=str(v)
                details[str(heading).strip()[:120]]=v
            accuracy=parse_number(value_at(row,accuracy_i),"Source Accuracy")
            accuracy_woc = None
            if source_type == "EXTERNAL":
                accuracy_woc = parse_number(value_at(row,accuracy_woc_i),"Source Accuracy - WOC")
            if accuracy is not None and accuracy>100:
                raise ValueError("Source Accuracy cannot exceed 100")
            if accuracy_woc is not None and accuracy_woc>100:
                raise ValueError("Source Accuracy - WOC cannot exceed 100")
            parsed.append({
                "biller_name":biller[:120],"display_name":display_name[:120],
                "project":selected_project,"work_date":parse_work_date(value_at(row,date_i)),
                "billed_processed":parse_number(
                    value_at(row,billed_i),"BILLS PROCESSED",non_numeric_as_blank=True
                ),
                "audited":parse_number(
                    value_at(row,audited_i),"AUDITED",non_numeric_as_blank=True
                ),
                "error_count":parse_number(value_at(row,error_i),"ERROR"),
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
            projects=conn.execute(text("SELECT id,name FROM projects WHERE is_active=TRUE ORDER BY name")).mappings().all()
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
                token=secrets.token_urlsafe(24)
                PENDING_IMPORTS[token]={"source_type":source_type,"rows":rows,
                    "filename":upload.filename[:255],"project_id":project["id"]}
                session[f"daily_preview_token_{source_type}"]=token
                flash(f"Validated {len(rows)} {source_type} biller record(s) for {project['name']}. Review before importing.","success")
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
    if not pending or pending["source_type"]!=source_type:
        flash("Preview expired. Please upload the workbook again.","error")
        return redirect(url_for("daily_upload",source_type=source_type))
    rows,filename=pending["rows"],pending["filename"]
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            for row in rows:
                conn.execute(text("""
                    INSERT INTO daily_biller_accuracy
                      (project_id,source_type,work_date,biller_name,billed_processed,
                       audited,error_count,accuracy_pct,accuracy_woc_pct,source_details,source_file)
                    VALUES
                      (:project_id,:source_type,:work_date,:biller_name,:billed_processed,
                       :audited,:error_count,:accuracy_pct,:accuracy_woc_pct,CAST(:source_details AS JSONB),:source_file)
                    ON CONFLICT (project_id,source_type,work_date,biller_name)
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
                  (source_type,source_file,rows_read,rows_imported,status,notes)
                VALUES (:source_type,:source_file,:rows_read,:rows_imported,'SUCCESS',
                  'Stored exact source accuracy and individual workbook columns with conflict-safe biller/date upsert')
            """),{"source_type":source_type,"source_file":filename,
                  "rows_read":len(rows),"rows_imported":len(rows)})
        PENDING_IMPORTS.pop(token,None)
        session.pop(f"daily_preview_token_{source_type}",None)
        flash(f"Successfully imported {len(rows)} {source_type} biller record(s). Other billers, dates, and existing history were preserved.","success")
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
                    FROM daily_import_history ORDER BY created_at DESC LIMIT 100
                """)).mappings().all()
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)

                               THEN (source_details ->> 'PER AUDITED ACCURACY - WOC')::NUMERIC
                           ELSE NULL
                       END
                   ) * audited) AS accuracy_woc_weighted_sum,
                   SUM(CASE WHEN COALESCE(
                       accuracy_woc_pct,
                       CASE
                           WHEN source_type = 'EXTERNAL'
                                AND jsonb_typeof(source_details -> 'PER AUDITED ACCURACY - WOC') = 'number'
                               THEN (source_details ->> 'PER AUDITED ACCURACY - WOC')::NUMERIC
                           WHEN source_type = 'EXTERNAL'
                                AND jsonb_typeof(source_details -> 'PER AUDITED ACCURACY - WOC') = 'string'
                                AND (source_details ->> 'PER AUDITED ACCURACY - WOC') ~ '^[0-9]+(\\.[0-9]+)?
            WHERE project_id = :project_id
              AND EXTRACT(YEAR FROM work_date) = :year
            GROUP BY project_id, source_type, work_date
        ),
        daily_source_totals AS (
            SELECT project_id, source_type, work_date,
                   billed_processed, audited, error_count, accuracy_weighted_sum, accuracy_weight
            FROM daily_biller_totals
            UNION ALL
            SELECT d.project_id, d.source_type, d.work_date,
                   d.billed_processed, d.audited, d.error_count,
                   NULL::NUMERIC AS accuracy_weighted_sum, NULL::NUMERIC AS accuracy_weight
            FROM daily_accuracy d
            WHERE d.project_id = :project_id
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
            WHERE report_year = :year AND project_id = :project_id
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
               (
                   SELECT SUM((kv.value #>> '{}')::NUMERIC)
                   FROM daily_biller_accuracy db
                   CROSS JOIN LATERAL jsonb_each(db.source_details) AS kv(key, value)
                   WHERE db.project_id = :project_id
                     AND db.source_type = 'EXTERNAL'
                     AND EXTRACT(YEAR FROM db.work_date) = :year
                     AND EXTRACT(MONTH FROM db.work_date) = k.report_month
                     AND jsonb_typeof(kv.value) = 'number'
                     AND regexp_replace(lower(kv.key), '[^a-z0-9]', '', 'g') = 'disputewoc'
               ) AS disputes,
               COALESCE((
                   SELECT CASE WHEN SUM(d.accuracy_weight) = 0 THEN NULL
                               ELSE SUM(d.accuracy_weighted_sum) / SUM(d.accuracy_weight) END
                   FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ), m.external_accuracy) AS external_accuracy,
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
        ORDER BY k.report_month
    """
    with engine.begin() as conn:
        ensure_daily_table(conn)
        return conn.execute(
            text(query), {"year": year, "project_id": project_id}
        ).mappings().all()


@app.get("/")
def dashboard():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_projects()
            rows = get_monthly_rows(project_id, year)
        except SQLAlchemyError:
            db_status = "Connection error"
    return render_template(
        "dashboard.html",
        year=year,
        project_id=project_id,
        projects=projects,
        rows=rows,
        db_status=db_status,
    )


@app.get("/running-accuracy")
def running_accuracy():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_projects()
            rows = get_monthly_rows(project_id, year)
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "running_accuracy.html",
        year=year,
        project_id=project_id,
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        db_status=db_status,
    )

 
@app.get("/accuracy-per-field")
def accuracy_per_field():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_projects()
                if project_id is not None:
                    # Individual ZB/ZC columns are retained in source_details
                    # during EXTERNAL imports. Aggregate those numeric values
                    # directly; never mix INTERNAL records into this report.
                    rows = conn.execute(
                        text("""
                            SELECT
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                kv.key AS field_name,
                                SUM(
                                    CASE
                                        WHEN jsonb_typeof(kv.value) = 'number'
                                            THEN (kv.value::text)::NUMERIC
                                        WHEN jsonb_typeof(kv.value) = 'string'
                                             AND (kv.value #>> '{}') ~ '^[0-9]+(\\.[0-9]+)?$'
                                            THEN (kv.value #>> '{}')::NUMERIC
                                        ELSE 0
                                    END
                                ) AS error_count
                            FROM daily_biller_accuracy d
                            CROSS JOIN LATERAL jsonb_each(d.source_details) AS kv(key, value)
                            WHERE d.project_id = :project_id
                              AND d.source_type = 'EXTERNAL'
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                              AND regexp_replace(kv.key, '[^A-Za-z0-9]', '', 'g') ~* '^(ZB|ZC)[0-9]+$'
                            GROUP BY EXTRACT(MONTH FROM d.work_date), kv.key
                            HAVING SUM(
                                CASE
                                    WHEN jsonb_typeof(kv.value) = 'number'
                                        THEN (kv.value::text)::NUMERIC
                                    WHEN jsonb_typeof(kv.value) = 'string'
                                         AND (kv.value #>> '{}') ~ '^[0-9]+(\\.[0-9]+)?$'
                                        THEN (kv.value #>> '{}')::NUMERIC
                                    ELSE 0
                                END
                            ) <> 0
                            ORDER BY kv.key, report_month
                        """),
                        {"project_id": project_id, "year": year},
                    ).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    field_names = sorted({r["field_name"] for r in rows})
    return render_template(
        "accuracy_per_field.html",
        year=year,
        project_id=project_id,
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
        ADD COLUMN IF NOT EXISTS accuracy_pct NUMERIC(9,4),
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
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_import_history (
            id BIGSERIAL PRIMARY KEY,
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            source_file VARCHAR(255) NOT NULL,
            rows_read INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            status VARCHAR(20) NOT NULL,
            notes TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))


HEADER_ALIASES = {}

INTERNAL_DETAIL_EXCLUSIONS = {
    "date", "name", "user", "billsprocessed", "audited", "error", "accuracy",
}
EXTERNAL_DETAIL_EXCLUSIONS = {
    "fields", "errorcategory", "rootcause", "date", "name", "user",
    "billsprocessed", "audited", "error", "perauditedaccuracy",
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
    return number


def read_workbook_rows(file_storage):
    filename = (file_storage.filename or "").lower()
    raw = file_storage.read()
    if filename.endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(BytesIO(raw), read_only=True, data_only=True)
        if not wb.worksheets:
            raise ValueError("Workbook has no worksheets")
        ws = wb.active
        iterator = ws.iter_rows(values_only=True)
        headers = next(iterator, None)
        rows = list(iterator)
        wb.close()
    elif filename.endswith(".ods"):
        try:
            import pandas as pd
            frame = pd.read_excel(BytesIO(raw), engine="odf", header=None)
        except ImportError:
            raise ValueError("ODS support is not installed. Please contact the administrator.")
        except Exception as exc:
            raise ValueError(f"Unable to read ODS workbook: {exc}")
        if frame.empty:
            raise ValueError("Workbook has no worksheets or data")
        frame = frame.astype(object).where(pd.notna(frame), None)
        headers, rows = frame.iloc[0].tolist(), frame.iloc[1:].itertuples(index=False, name=None)
    else:
        raise ValueError("Only .xlsx and .ods files are supported.")
    if not headers:
        raise ValueError("The first row must contain column headers")
    return list(headers), rows


def parse_daily_workbook(file_storage, source_type, selected_project):
    headers, data_rows = read_workbook_rows(file_storage)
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
    user_i, name_i = find("USER"), find("NAME")
    biller_i = user_i if user_i is not None else name_i
    if source_type == "INTERNAL":
        accuracy_i = find("ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "ACCURACY": accuracy_i}
        excluded = INTERNAL_DETAIL_EXCLUSIONS
    else:
        accuracy_i = find("PER AUDITED ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "PER AUDITED ACCURACY": accuracy_i}
        excluded = EXTERNAL_DETAIL_EXCLUSIONS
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
            biller = str(value_at(row,biller_i) or "").strip()
            if not biller:
                continue
            display_name = str(value_at(row,name_i) or "").strip() if name_i is not None else biller
            details={}
            details["Biller Display Name"] = display_name
            for idx,heading in enumerate(headers):
                key=normalized_header(heading)
                if not key or key in excluded or idx>=len(row):
                    continue
                v=row[idx]
                if v is None or str(v).strip()=="":
                    continue
                if isinstance(v,(datetime,date)):
                    v=v.isoformat()
                elif not isinstance(v,(str,int,float,bool)):
                    v=str(v)
                details[str(heading).strip()[:120]]=v
            accuracy=parse_number(value_at(row,accuracy_i),"Source Accuracy")
            if accuracy is not None and accuracy>100:
                raise ValueError("Source Accuracy cannot exceed 100")
            parsed.append({
                "biller_name":biller[:120],"display_name":display_name[:120],
                "project":selected_project,"work_date":parse_work_date(value_at(row,date_i)),
                "billed_processed":parse_number(
                    value_at(row,billed_i),"BILLS PROCESSED",non_numeric_as_blank=True
                ),
                "audited":parse_number(
                    value_at(row,audited_i),"AUDITED",non_numeric_as_blank=True
                ),
                "error_count":parse_number(value_at(row,error_i),"ERROR"),
                "accuracy_pct":accuracy,"source_details":details,"row_number":row_no,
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
            projects=conn.execute(text("SELECT id,name FROM projects WHERE is_active=TRUE ORDER BY name")).mappings().all()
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
                token=secrets.token_urlsafe(24)
                PENDING_IMPORTS[token]={"source_type":source_type,"rows":rows,
                    "filename":upload.filename[:255],"project_id":project["id"]}
                session[f"daily_preview_token_{source_type}"]=token
                flash(f"Validated {len(rows)} {source_type} biller record(s) for {project['name']}. Review before importing.","success")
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
    if not pending or pending["source_type"]!=source_type:
        flash("Preview expired. Please upload the workbook again.","error")
        return redirect(url_for("daily_upload",source_type=source_type))
    rows,filename=pending["rows"],pending["filename"]
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            for row in rows:
                conn.execute(text("""
                    INSERT INTO daily_biller_accuracy
                      (project_id,source_type,work_date,biller_name,billed_processed,
                       audited,error_count,accuracy_pct,source_details,source_file)
                    VALUES
                      (:project_id,:source_type,:work_date,:biller_name,:billed_processed,
                       :audited,:error_count,:accuracy_pct,CAST(:source_details AS JSONB),:source_file)
                    ON CONFLICT (project_id,source_type,work_date,biller_name)
                    DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                      audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,
                      accuracy_pct=EXCLUDED.accuracy_pct,source_details=EXCLUDED.source_details,
                      source_file=EXCLUDED.source_file,imported_at=NOW()
                """),{**row,"source_type":source_type,
                    "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                    "source_file":filename})
            conn.execute(text("""
                INSERT INTO daily_import_history
                  (source_type,source_file,rows_read,rows_imported,status,notes)
                VALUES (:source_type,:source_file,:rows_read,:rows_imported,'SUCCESS',
                  'Stored exact source accuracy and individual workbook columns with conflict-safe biller/date upsert')
            """),{"source_type":source_type,"source_file":filename,
                  "rows_read":len(rows),"rows_imported":len(rows)})
        PENDING_IMPORTS.pop(token,None)
        session.pop(f"daily_preview_token_{source_type}",None)
        flash(f"Successfully imported {len(rows)} {source_type} biller record(s). Other billers, dates, and existing history were preserved.","success")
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
                    FROM daily_import_history ORDER BY created_at DESC LIMIT 100
                """)).mappings().all()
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)

                               THEN (source_details ->> 'PER AUDITED ACCURACY - WOC')::NUMERIC
                           ELSE NULL
                       END
                   ) IS NOT NULL THEN audited ELSE 0 END) AS accuracy_woc_weight
            FROM daily_biller_accuracy
            WHERE project_id = :project_id
              AND EXTRACT(YEAR FROM work_date) = :year
            GROUP BY project_id, source_type, work_date
        ),
        daily_source_totals AS (
            SELECT project_id, source_type, work_date,
                   billed_processed, audited, error_count, accuracy_weighted_sum, accuracy_weight
            FROM daily_biller_totals
            UNION ALL
            SELECT d.project_id, d.source_type, d.work_date,
                   d.billed_processed, d.audited, d.error_count,
                   NULL::NUMERIC AS accuracy_weighted_sum, NULL::NUMERIC AS accuracy_weight
            FROM daily_accuracy d
            WHERE d.project_id = :project_id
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
            WHERE report_year = :year AND project_id = :project_id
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
               (
                   SELECT SUM((kv.value #>> '{}')::NUMERIC)
                   FROM daily_biller_accuracy db
                   CROSS JOIN LATERAL jsonb_each(db.source_details) AS kv(key, value)
                   WHERE db.project_id = :project_id
                     AND db.source_type = 'EXTERNAL'
                     AND EXTRACT(YEAR FROM db.work_date) = :year
                     AND EXTRACT(MONTH FROM db.work_date) = k.report_month
                     AND jsonb_typeof(kv.value) = 'number'
                     AND regexp_replace(lower(kv.key), '[^a-z0-9]', '', 'g') = 'disputewoc'
               ) AS disputes,
               COALESCE((
                   SELECT CASE WHEN SUM(d.accuracy_weight) = 0 THEN NULL
                               ELSE SUM(d.accuracy_weighted_sum) / SUM(d.accuracy_weight) END
                   FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ), m.external_accuracy) AS external_accuracy,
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
        ORDER BY k.report_month
    """
    with engine.begin() as conn:
        ensure_daily_table(conn)
        return conn.execute(
            text(query), {"year": year, "project_id": project_id}
        ).mappings().all()


@app.get("/")
def dashboard():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_projects()
            rows = get_monthly_rows(project_id, year)
        except SQLAlchemyError:
            db_status = "Connection error"
    return render_template(
        "dashboard.html",
        year=year,
        project_id=project_id,
        projects=projects,
        rows=rows,
        db_status=db_status,
    )


@app.get("/running-accuracy")
def running_accuracy():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_projects()
            rows = get_monthly_rows(project_id, year)
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    return render_template(
        "running_accuracy.html",
        year=year,
        project_id=project_id,
        projects=projects,
        selected_project=selected_project,
        rows=rows,
        db_status=db_status,
    )

 
@app.get("/accuracy-per-field")
def accuracy_per_field():
    current_year = datetime.now().year
    year = request.args.get("year", current_year, type=int)
    project_id = request.args.get("project_id", type=int)
    db_status = "Not configured"
    projects = []
    rows = []
    if engine:
        try:
            with engine.begin() as conn:
                ensure_daily_table(conn)
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_projects()
                if project_id is not None:
                    # Individual ZB/ZC columns are retained in source_details
                    # during EXTERNAL imports. Aggregate those numeric values
                    # directly; never mix INTERNAL records into this report.
                    rows = conn.execute(
                        text("""
                            SELECT
                                EXTRACT(MONTH FROM d.work_date)::INTEGER AS report_month,
                                kv.key AS field_name,
                                SUM(
                                    CASE
                                        WHEN jsonb_typeof(kv.value) = 'number'
                                            THEN (kv.value::text)::NUMERIC
                                        WHEN jsonb_typeof(kv.value) = 'string'
                                             AND (kv.value #>> '{}') ~ '^[0-9]+(\\.[0-9]+)?$'
                                            THEN (kv.value #>> '{}')::NUMERIC
                                        ELSE 0
                                    END
                                ) AS error_count
                            FROM daily_biller_accuracy d
                            CROSS JOIN LATERAL jsonb_each(d.source_details) AS kv(key, value)
                            WHERE d.project_id = :project_id
                              AND d.source_type = 'EXTERNAL'
                              AND EXTRACT(YEAR FROM d.work_date) = :year
                              AND regexp_replace(kv.key, '[^A-Za-z0-9]', '', 'g') ~* '^(ZB|ZC)[0-9]+$'
                            GROUP BY EXTRACT(MONTH FROM d.work_date), kv.key
                            HAVING SUM(
                                CASE
                                    WHEN jsonb_typeof(kv.value) = 'number'
                                        THEN (kv.value::text)::NUMERIC
                                    WHEN jsonb_typeof(kv.value) = 'string'
                                         AND (kv.value #>> '{}') ~ '^[0-9]+(\\.[0-9]+)?$'
                                        THEN (kv.value #>> '{}')::NUMERIC
                                    ELSE 0
                                END
                            ) <> 0
                            ORDER BY kv.key, report_month
                        """),
                        {"project_id": project_id, "year": year},
                    ).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    field_names = sorted({r["field_name"] for r in rows})
    return render_template(
        "accuracy_per_field.html",
        year=year,
        project_id=project_id,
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
        ADD COLUMN IF NOT EXISTS accuracy_pct NUMERIC(9,4),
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
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS daily_import_history (
            id BIGSERIAL PRIMARY KEY,
            source_type VARCHAR(10) NOT NULL CHECK (source_type IN ('INTERNAL','EXTERNAL')),
            source_file VARCHAR(255) NOT NULL,
            rows_read INTEGER NOT NULL DEFAULT 0,
            rows_imported INTEGER NOT NULL DEFAULT 0,
            status VARCHAR(20) NOT NULL,
            notes TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))


HEADER_ALIASES = {}

INTERNAL_DETAIL_EXCLUSIONS = {
    "date", "name", "user", "billsprocessed", "audited", "error", "accuracy",
}
EXTERNAL_DETAIL_EXCLUSIONS = {
    "fields", "errorcategory", "rootcause", "date", "name", "user",
    "billsprocessed", "audited", "error", "perauditedaccuracy",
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
    return number


def read_workbook_rows(file_storage):
    filename = (file_storage.filename or "").lower()
    raw = file_storage.read()
    if filename.endswith(".xlsx"):
        from openpyxl import load_workbook
        wb = load_workbook(BytesIO(raw), read_only=True, data_only=True)
        if not wb.worksheets:
            raise ValueError("Workbook has no worksheets")
        ws = wb.active
        iterator = ws.iter_rows(values_only=True)
        headers = next(iterator, None)
        rows = list(iterator)
        wb.close()
    elif filename.endswith(".ods"):
        try:
            import pandas as pd
            frame = pd.read_excel(BytesIO(raw), engine="odf", header=None)
        except ImportError:
            raise ValueError("ODS support is not installed. Please contact the administrator.")
        except Exception as exc:
            raise ValueError(f"Unable to read ODS workbook: {exc}")
        if frame.empty:
            raise ValueError("Workbook has no worksheets or data")
        frame = frame.astype(object).where(pd.notna(frame), None)
        headers, rows = frame.iloc[0].tolist(), frame.iloc[1:].itertuples(index=False, name=None)
    else:
        raise ValueError("Only .xlsx and .ods files are supported.")
    if not headers:
        raise ValueError("The first row must contain column headers")
    return list(headers), rows


def parse_daily_workbook(file_storage, source_type, selected_project):
    headers, data_rows = read_workbook_rows(file_storage)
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
    user_i, name_i = find("USER"), find("NAME")
    biller_i = user_i if user_i is not None else name_i
    if source_type == "INTERNAL":
        accuracy_i = find("ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "ACCURACY": accuracy_i}
        excluded = INTERNAL_DETAIL_EXCLUSIONS
    else:
        accuracy_i = find("PER AUDITED ACCURACY")
        required = {"DATE": date_i, "USER or NAME": biller_i, "BILLS PROCESSED": billed_i,
                    "AUDITED": audited_i, "ERROR": error_i, "PER AUDITED ACCURACY": accuracy_i}
        excluded = EXTERNAL_DETAIL_EXCLUSIONS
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
            biller = str(value_at(row,biller_i) or "").strip()
            if not biller:
                continue
            display_name = str(value_at(row,name_i) or "").strip() if name_i is not None else biller
            details={}
            details["Biller Display Name"] = display_name
            for idx,heading in enumerate(headers):
                key=normalized_header(heading)
                if not key or key in excluded or idx>=len(row):
                    continue
                v=row[idx]
                if v is None or str(v).strip()=="":
                    continue
                if isinstance(v,(datetime,date)):
                    v=v.isoformat()
                elif not isinstance(v,(str,int,float,bool)):
                    v=str(v)
                details[str(heading).strip()[:120]]=v
            accuracy=parse_number(value_at(row,accuracy_i),"Source Accuracy")
            if accuracy is not None and accuracy>100:
                raise ValueError("Source Accuracy cannot exceed 100")
            parsed.append({
                "biller_name":biller[:120],"display_name":display_name[:120],
                "project":selected_project,"work_date":parse_work_date(value_at(row,date_i)),
                "billed_processed":parse_number(
                    value_at(row,billed_i),"BILLS PROCESSED",non_numeric_as_blank=True
                ),
                "audited":parse_number(
                    value_at(row,audited_i),"AUDITED",non_numeric_as_blank=True
                ),
                "error_count":parse_number(value_at(row,error_i),"ERROR"),
                "accuracy_pct":accuracy,"source_details":details,"row_number":row_no,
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
            projects=conn.execute(text("SELECT id,name FROM projects WHERE is_active=TRUE ORDER BY name")).mappings().all()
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
                token=secrets.token_urlsafe(24)
                PENDING_IMPORTS[token]={"source_type":source_type,"rows":rows,
                    "filename":upload.filename[:255],"project_id":project["id"]}
                session[f"daily_preview_token_{source_type}"]=token
                flash(f"Validated {len(rows)} {source_type} biller record(s) for {project['name']}. Review before importing.","success")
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
    if not pending or pending["source_type"]!=source_type:
        flash("Preview expired. Please upload the workbook again.","error")
        return redirect(url_for("daily_upload",source_type=source_type))
    rows,filename=pending["rows"],pending["filename"]
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            for row in rows:
                conn.execute(text("""
                    INSERT INTO daily_biller_accuracy
                      (project_id,source_type,work_date,biller_name,billed_processed,
                       audited,error_count,accuracy_pct,source_details,source_file)
                    VALUES
                      (:project_id,:source_type,:work_date,:biller_name,:billed_processed,
                       :audited,:error_count,:accuracy_pct,CAST(:source_details AS JSONB),:source_file)
                    ON CONFLICT (project_id,source_type,work_date,biller_name)
                    DO UPDATE SET billed_processed=EXCLUDED.billed_processed,
                      audited=EXCLUDED.audited,error_count=EXCLUDED.error_count,
                      accuracy_pct=EXCLUDED.accuracy_pct,source_details=EXCLUDED.source_details,
                      source_file=EXCLUDED.source_file,imported_at=NOW()
                """),{**row,"source_type":source_type,
                    "source_details":json.dumps(row["source_details"],ensure_ascii=False),
                    "source_file":filename})
            conn.execute(text("""
                INSERT INTO daily_import_history
                  (source_type,source_file,rows_read,rows_imported,status,notes)
                VALUES (:source_type,:source_file,:rows_read,:rows_imported,'SUCCESS',
                  'Stored exact source accuracy and individual workbook columns with conflict-safe biller/date upsert')
            """),{"source_type":source_type,"source_file":filename,
                  "rows_read":len(rows),"rows_imported":len(rows)})
        PENDING_IMPORTS.pop(token,None)
        session.pop(f"daily_preview_token_{source_type}",None)
        flash(f"Successfully imported {len(rows)} {source_type} biller record(s). Other billers, dates, and existing history were preserved.","success")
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
                    FROM daily_import_history ORDER BY created_at DESC LIMIT 100
                """)).mappings().all()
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=True)
