import os
from datetime import datetime, date
import json
import re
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
    # The monthly matrix is project-specific. Avoid combining multiple
    # projects or accidentally displaying one project's row as "All Projects".
    if not engine or project_id is None:
        return []
    query = """
        WITH daily_biller_totals AS (
            SELECT project_id, source_type, work_date,
                   SUM(billed_processed) AS billed_processed,
                   SUM(audited) AS audited,
                   SUM(error_count) AS error_count
            FROM daily_biller_accuracy
            WHERE project_id = :project_id
              AND EXTRACT(YEAR FROM work_date) = :year
            GROUP BY project_id, source_type, work_date
        ),
        daily_source_totals AS (
            SELECT project_id, source_type, work_date,
                   billed_processed, audited, error_count
            FROM daily_biller_totals
            UNION ALL
            SELECT d.project_id, d.source_type, d.work_date,
                   d.billed_processed, d.audited, d.error_count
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
               COALESCE(
                   (SELECT SUM(d.billed_processed) FROM daily_source_totals d
                    WHERE d.source_type = 'EXTERNAL'
                      AND EXTRACT(MONTH FROM d.work_date) = k.report_month),
                   (SELECT SUM(d.billed_processed) FROM daily_source_totals d
                    WHERE d.source_type = 'INTERNAL'
                      AND EXTRACT(MONTH FROM d.work_date) = k.report_month),
                   m.billed_processed
               ) AS billed_processed,
               COALESCE(
                   (SELECT SUM(d.audited) FROM daily_source_totals d
                    WHERE d.source_type = 'EXTERNAL'
                      AND EXTRACT(MONTH FROM d.work_date) = k.report_month),
                   (SELECT SUM(d.audited) FROM daily_source_totals d
                    WHERE d.source_type = 'INTERNAL'
                      AND EXTRACT(MONTH FROM d.work_date) = k.report_month),
                   m.audited
               ) AS audited,
               COALESCE(
                   (SELECT SUM(d.error_count) FROM daily_source_totals d
                    WHERE d.source_type = 'EXTERNAL'
                      AND EXTRACT(MONTH FROM d.work_date) = k.report_month),
                   (SELECT SUM(d.error_count) FROM daily_source_totals d
                    WHERE d.source_type = 'INTERNAL'
                      AND EXTRACT(MONTH FROM d.work_date) = k.report_month),
                   m.error_count
               ) AS error_count,
               COALESCE((
                   SELECT CASE WHEN SUM(d.audited) = 0 THEN NULL
                               ELSE ((SUM(d.audited) - SUM(d.error_count)) / SUM(d.audited)) * 100 END
                   FROM daily_source_totals d
                   WHERE d.source_type = 'EXTERNAL'
                     AND EXTRACT(MONTH FROM d.work_date) = k.report_month
               ), m.external_accuracy) AS external_accuracy,
               COALESCE((
                   SELECT CASE WHEN SUM(d.audited) = 0 THEN NULL
                               ELSE ((SUM(d.audited) - SUM(d.error_count)) / SUM(d.audited)) * 100 END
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
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
                db_status = "Connected"
                projects = get_projects()
                if project_id is not None:
                    rows = conn.execute(
                        text("""
                            SELECT report_month, field_name, audited_count,
                                   error_count, accuracy_pct
                            FROM field_accuracy
                            WHERE project_id = :project_id AND report_year = :year
                            ORDER BY field_name, report_month
                        """),
                        {"project_id": project_id, "year": year},
                    ).mappings().all()
        except SQLAlchemyError:
            db_status = "Connection error"
    selected_project = next((p for p in projects if p["id"] == project_id), None)
    field_names = sorted({r["field_name"] for r in rows})
    if not field_names:
        field_names = ["Consignee", "Shipper", "Bill to", "Term"]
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
            billed_processed NUMERIC(14,2) NOT NULL,
            audited NUMERIC(14,2) NOT NULL,
            error_count NUMERIC(14,2) NOT NULL,
            source_file VARCHAR(255) NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (project_id, source_type, work_date, biller_name)
        )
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


HEADER_ALIASES = {
    "biller": {"biller", "billername", "username", "user", "employee", "employee name", "name"},
    "project": {"project", "projectname", "account", "accountname"},
    "date": {"date", "workdate", "billingdate", "reportdate", "processdate"},
    "billed_processed": {"billedprocessed", "billed", "processed", "totalbilledprocessed"},
    "audited": {"audited", "total audited", "audit", "total audit"},
    "error_count": {"error", "errors", "errorcount", "totalerror", "totalerrors"},
}


def normalized_header(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").strip().lower())


def parse_work_date(value):
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (int, float)):
        # Excel serial date support
        from openpyxl.utils.datetime import from_excel
        return from_excel(value).date().isoformat()
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Missing work date")
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%m/%d/%y", "%d/%m/%Y", "%d-%b-%Y", "%b %d, %Y"):
        try:
            return datetime.strptime(raw, fmt).date().isoformat()
        except ValueError:
            continue
    raise ValueError(f"Unrecognized date: {raw}")


def parse_number(value, label):
    if value is None or str(value).strip() == "":
        raise ValueError(f"Missing {label}")
    try:
        number = float(str(value).replace(",", "").replace("%", "").strip())
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be numeric")
    if number < 0:
        raise ValueError(f"{label} cannot be negative")
    return number


def parse_daily_workbook(file_storage):
    filename = (file_storage.filename or "").lower()
    file_bytes = file_storage.read()
    if filename.endswith(".xlsx"):
        from openpyxl import load_workbook
        workbook = load_workbook(BytesIO(file_bytes), read_only=True, data_only=True)
        if not workbook.worksheets:
            raise ValueError("Workbook has no worksheets")
        sheet = workbook.active
        iterator = sheet.iter_rows(values_only=True)
        headers = next(iterator, None)
        data_rows = list(iterator)
        workbook.close()
    elif filename.endswith(".ods"):
        try:
            import pandas as pd
            frame = pd.read_excel(BytesIO(file_bytes), engine="odf", header=None)
        except ImportError:
            raise ValueError("ODS support is not installed yet. Please try again after the next deployment.")
        except Exception as exc:
            raise ValueError(f"Unable to read ODS workbook: {exc}")
        if frame.empty:
            raise ValueError("Workbook has no worksheets or data")
        frame = frame.astype(object).where(pd.notna(frame), None)
        headers = frame.iloc[0].tolist()
        data_rows = frame.iloc[1:].itertuples(index=False, name=None)
    else:
        raise ValueError("Only .xlsx and .ods files are supported.")

    if not headers:
        raise ValueError("The first row must contain column headers")
    positions = {}
    aliases = {key: {normalized_header(v) for v in values} for key, values in HEADER_ALIASES.items()}
    for index, heading in enumerate(headers):
        normalized = normalized_header(heading)
        for key, accepted in aliases.items():
            if normalized in accepted and key not in positions:
                positions[key] = index
    required = ("biller", "project", "date", "billed_processed", "audited", "error_count")
    missing = [key for key in required if key not in positions]
    if missing:
        raise ValueError("Missing required columns: " + ", ".join(missing))
    parsed = []
    errors = []
    for row_number, row in enumerate(data_rows, start=2):
        if not row or all(value is None or str(value).strip() == "" for value in row):
            continue
        try:
            biller_name = str(row[positions["biller"]] or "").strip()
            if not biller_name:
                raise ValueError("Missing biller name")
            project_name = str(row[positions["project"]] or "").strip().upper()
            if not project_name:
                raise ValueError("Missing project")
            parsed.append({
                "biller_name": biller_name[:120],
                "project": project_name,
                "work_date": parse_work_date(row[positions["date"]]),
                "billed_processed": parse_number(row[positions["billed_processed"]], "Billed Processed"),
                "audited": parse_number(row[positions["audited"]], "Audited"),
                "error_count": parse_number(row[positions["error_count"]], "Error"),
                "row_number": row_number,
            })
        except (ValueError, IndexError) as exc:
            errors.append(f"Row {row_number}: {exc}")
    if not parsed and not errors:
        raise ValueError("No data rows found below the headers")
    if errors:
        raise ValueError(" | ".join(errors[:10]))
    if len(parsed) > 500:
        raise ValueError("Maximum 500 biller daily rows per upload")
    return parsed


@app.route("/upload/<source_type>", methods=["GET", "POST"])
def daily_upload(source_type):
    source_type = source_type.upper()
    if source_type not in ("INTERNAL", "EXTERNAL"):
        return "Not found", 404
    db_status = "Connected" if engine else "Not configured"
    if not engine:
        flash("Database is not configured.", "error")
        return render_template("daily_upload.html", source_type=source_type, db_status=db_status, preview=None)
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            projects = conn.execute(text("SELECT id, name FROM projects WHERE is_active=TRUE ORDER BY name")).mappings().all()
    except SQLAlchemyError:
        flash("Unable to connect to the database.", "error")
        return render_template("daily_upload.html", source_type=source_type, db_status="Connection error", preview=None)

    if request.method == "POST":
        upload = request.files.get("workbook")
        if not upload or not upload.filename:
            flash("Choose an .xlsx or .ods workbook first.", "error")
        elif not upload.filename.lower().endswith((".xlsx", ".ods")):
            flash("Only .xlsx and .ods files are supported.", "error")
        else:
            try:
                rows = parse_daily_workbook(upload)
                project_lookup = {p["name"].strip().upper(): p["id"] for p in projects}
                unknown = sorted({r["project"] for r in rows if r["project"] not in project_lookup})
                if unknown:
                    raise ValueError("Unknown project name(s): " + ", ".join(unknown))
                for row in rows:
                    row["project_id"] = project_lookup[row["project"]]
                session[f"daily_preview_{source_type}"] = rows
                session[f"daily_filename_{source_type}"] = upload.filename[:255]
                flash(f"Validated {len(rows)} biller daily record(s). Review the preview, then confirm import.", "success")
            except Exception as exc:
                flash(str(exc), "error")

    preview = session.get(f"daily_preview_{source_type}")
    filename = session.get(f"daily_filename_{source_type}")
    return render_template("daily_upload.html", source_type=source_type, db_status=db_status,
                           preview=preview, filename=filename, projects=projects)


@app.post("/upload/<source_type>/confirm")
def confirm_daily_upload(source_type):
    source_type = source_type.upper()
    if source_type not in ("INTERNAL", "EXTERNAL"):
        return "Not found", 404
    rows = session.get(f"daily_preview_{source_type}")
    filename = session.get(f"daily_filename_{source_type}", "daily-upload.xlsx")
    if not rows:
        flash("Preview expired. Please upload the workbook again.", "error")
        return redirect(url_for("daily_upload", source_type=source_type))
    try:
        with engine.begin() as conn:
            ensure_daily_table(conn)
            for row in rows:
                conn.execute(text("""
                    INSERT INTO daily_biller_accuracy
                      (project_id, source_type, work_date, biller_name, billed_processed,
                       audited, error_count, source_file)
                    VALUES
                      (:project_id, :source_type, :work_date, :biller_name, :billed_processed,
                       :audited, :error_count, :source_file)
                    ON CONFLICT (project_id, source_type, work_date, biller_name)
                    DO UPDATE SET
                      billed_processed = EXCLUDED.billed_processed,
                      audited = EXCLUDED.audited,
                      error_count = EXCLUDED.error_count,
                      source_file = EXCLUDED.source_file,
                      imported_at = NOW()
                """), {**row, "source_type": source_type, "source_file": filename})
            conn.execute(text("""
                INSERT INTO daily_import_history
                  (source_type, source_file, rows_read, rows_imported, status, notes)
                VALUES (:source_type, :source_file, :rows_read, :rows_imported, 'SUCCESS',
                        'Biller records inserted or updated by project, source, work date, and biller')
            """), {"source_type": source_type, "source_file": filename,
                   "rows_read": len(rows), "rows_imported": len(rows)})
        session.pop(f"daily_preview_{source_type}", None)
        session.pop(f"daily_filename_{source_type}", None)
        flash(f"Successfully imported {len(rows)} {source_type} biller record(s). Re-importing the same biller/date updates that biller only.", "success")
    except SQLAlchemyError as exc:
        flash("Import failed. No partial changes were committed. Check database connectivity and try again.", "error")
    return redirect(url_for("daily_upload", source_type=source_type))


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
