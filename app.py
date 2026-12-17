import os
from datetime import datetime
from flask import Flask, render_template, request
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-only-change-this")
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
        SELECT report_month, billed_processed, audited, error_count,
               external_accuracy, internal_accuracy
        FROM monthly_metrics
        WHERE report_year = :year AND project_id = :project_id
        ORDER BY report_month
    """
    with engine.connect() as conn:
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
