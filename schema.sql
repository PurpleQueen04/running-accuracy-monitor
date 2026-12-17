-- Running Accuracy Monitor
-- Safe, additive schema: no DROP/TRUNCATE statements.
CREATE TABLE IF NOT EXISTS projects (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS monthly_metrics (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id),
    report_year INTEGER NOT NULL,
    report_month INTEGER NOT NULL CHECK (report_month BETWEEN 1 AND 12),
    billed_processed NUMERIC(14,2),
    audited NUMERIC(14,2),
    error_count NUMERIC(14,2),
    external_accuracy NUMERIC(7,4),
    internal_accuracy NUMERIC(7,4),
    source_file VARCHAR(255),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, report_year, report_month)
);

CREATE TABLE IF NOT EXISTS field_accuracy (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id),
    report_year INTEGER NOT NULL,
    report_month INTEGER NOT NULL CHECK (report_month BETWEEN 1 AND 12),
    field_name VARCHAR(100) NOT NULL,
    audited_count NUMERIC(14,2),
    error_count NUMERIC(14,2),
    accuracy_pct NUMERIC(7,4),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, report_year, report_month, field_name)
);

CREATE TABLE IF NOT EXISTS biller_classification (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT NOT NULL REFERENCES projects(id),
    report_year INTEGER NOT NULL,
    report_month INTEGER NOT NULL CHECK (report_month BETWEEN 1 AND 12),
    classification VARCHAR(50) NOT NULL,
    biller_count INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, report_year, report_month, classification)
);

CREATE TABLE IF NOT EXISTS source_imports (
    id BIGSERIAL PRIMARY KEY,
    project_id BIGINT REFERENCES projects(id),
    source_file VARCHAR(255) NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'PENDING',
    rows_read INTEGER NOT NULL DEFAULT 0,
    rows_imported INTEGER NOT NULL DEFAULT 0,
    rows_skipped INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO projects (name) VALUES
    ('SAIA'), ('EXLA'), ('EXLA_RA'), ('CXIT'), ('ACT')
ON CONFLICT (name) DO NOTHING;
