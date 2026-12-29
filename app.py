import os
from datetime import datetime, date
import json
import re
import secrets
from io import BytesIO
import zipfile
import xml.etree.ElementTree as ET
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
               (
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
         AND CAST(:site AS VARCHAR) IS NULL
        ORDER BY k.report_month
    """
    with engine.begin() as conn:
        ensure_daily_table(conn)
        return conn.execute(
            text(query), {"year": year, "project_id": project_id, "site": site}
        ).mappings().all()


@app.get("/")
def dashboard():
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
        internal = latest_value(month_rows, "internal_accuracy")
        external_target = 98.5 if str(project["name"]).strip().upper() == "SAIA" else 95.0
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
            "internal": internal,
            "external_target": external_target,
            "internal_target": internal_target,
            "external_below": external_wc is not None and external_wc < external_target,
            "woc_below": external_woc is not None and external_woc < external_target,
            "internal_below": internal is not None and internal < internal_target,
            "has_data": bool(month_rows),
        }

    if engine:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "Connected"
            projects = get_projects()
            selected_project = next((p for p in projects if p["id"] == project_id), None)
            if selected_project:
                selected_rows = get_monthly_rows(project_id, year, site)
                if site is None:
                    for site_name in ("Leyte", "Manila"):
                        site_rows = get_monthly_rows(project_id, year, site_name)
                        comparison_rows.append(make_summary(selected_project, site_rows, site_name))
                else:
                    comparison_rows.append(make_summary(selected_project, selected_rows, site))
            else:
                for project in projects:
                    project_rows = get_monthly_rows(project["id"], year, site)
                    project_summaries.append(make_summary(project, project_rows, site))
                comparison_rows = project_summaries

            # Dashboard totals are volume totals only. Accuracy percentages are never
            # averaged across different projects.
            total_rows = [selected_rows] if selected_project else [
                get_monthly_rows(p["id"], year, site) for p in projects
            ]
            totals = {
                "billed": sum(number(r["billed_processed"]) for group in total_rows for r in group),
                "audited": sum(number(r["audited"]) for group in total_rows for r in group),
                "errors": sum(number(r["error_count"]) for group in total_rows for r in group),
                "disputes": sum(number(r["disputes"]) for group in total_rows for r in group),
            }

            # Accuracy trend: one project's three accuracy measures when selected;
            # otherwise, one External WC line per project to avoid invalid averaging.
            palette = ["#4568e8", "#8064d9", "#2d9eb5", "#d18a35", "#2f9b72", "#c65b78"]
            if selected_project:
                chart_rows = selected_rows
                definitions = [
                    ("External Accuracy - WC", "external_accuracy_wc", palette[0]),
                    ("External Accuracy - WOC", "external_accuracy_woc", palette[1]),
                    ("Internal Accuracy", "internal_accuracy", palette[2]),
                ]
                for label, key, color in definitions:
                    values = {int(r["report_month"]): number(r[key]) for r in chart_rows if r.get(key) is not None}
                    points = []
                    for month_num, value in sorted(values.items()):
                        x = 36 + (month_num - 1) * 62
                        y = 150 - (max(0, min(100, value)) * 1.35)
                        points.append(f"{x:.1f},{y:.1f}")
                    if points:
                        trend_series.append({"label": label, "color": color, "points": " ".join(points)})
            else:
                for index, project in enumerate(projects):
                    chart_rows = get_monthly_rows(project["id"], year, site)
                    values = {int(r["report_month"]): number(r["external_accuracy_wc"])
                              for r in chart_rows if r.get("external_accuracy_wc") is not None}
                    points = []
                    for month_num, value in sorted(values.items()):
                        x = 36 + (month_num - 1) * 62
                        y = 150 - (max(0, min(100, value)) * 1.35)
                        points.append(f"{x:.1f},{y:.1f}")
                    if points:
                        trend_series.append({
                            "label": project["name"],
                            "color": palette[index % len(palette)],
                            "points": " ".join(points),
                        })

            for summary in comparison_rows:
                if not summary["has_data"]:
                    continue
                for metric, value, target in (
                    ("External Accuracy - WC", summary["external_wc"], summary["external_target"]),
                    ("External Accuracy - WOC", summary["external_woc"], summary["external_target"]),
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
            projects = get_projects()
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
                projects = get_projects()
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


def read_ods_stream(raw):
    """Read the first ODS sheet row-by-row to avoid loading a full Pandas frame."""
    table_ns = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}"
    office_ns = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
    text_ns = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"
    row_tag = table_ns + "table-row"
    table_tag = table_ns + "table"
    cell_tags = {table_ns + "table-cell", table_ns + "covered-table-cell"}

    def rows():
        try:
            archive = zipfile.ZipFile(BytesIO(raw))
            stream = archive.open("content.xml")
            try:
                in_first_table = False
                found_table = False
                for event, elem in ET.iterparse(stream, events=("start", "end")):
                    if event == "start" and elem.tag == table_tag and not found_table:
                        in_first_table = True
                        found_table = True
                        continue
                    if event == "end" and elem.tag == row_tag and in_first_table:
                        values = []
                        for cell in list(elem):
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
                                paragraphs = []
                                for paragraph in cell.iter(text_ns + "p"):
                                    paragraphs.append("".join(paragraph.itertext()))
                                text_value = "\n".join(paragraphs).strip()
                                value = text_value if text_value else value
                            values.extend([value] * repeat)
                        yield values
                        elem.clear()
                    elif event == "end" and elem.tag == table_tag and in_first_table:
                        break
            finally:
                stream.close()
                archive.close()
        except (zipfile.BadZipFile, KeyError, ET.ParseError, ValueError) as exc:
            raise ValueError(f"Unable to read ODS workbook: {exc}")

    iterator = rows()
    try:
        headers = next(iterator)
    except StopIteration:
        raise ValueError("Workbook has no worksheets or data")
    return headers, iterator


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
        headers, rows = read_ods_stream(raw)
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
    site_i = find("SITE")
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
            biller = str(value_at(row,biller_i) or "").strip()
            if not biller:
                continue
            display_name = str(value_at(row,name_i) or "").strip() if name_i is not None else biller
            site_value = str(value_at(row, site_i) or "").strip()
            if site_value.casefold() not in ("leyte", "manila"):
                raise ValueError(f"SITE must be Leyte or Manila (found: {site_value or 'blank'})")
            site_value = "Leyte" if site_value.casefold() == "leyte" else "Manila"
            details={}
            details["Biller Display Name"] = display_name
            details["SITE"] = site_value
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
                "project":selected_project,"site":site_value,"work_date":parse_work_date(value_at(row,date_i)),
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
