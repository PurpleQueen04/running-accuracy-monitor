# Running Accuracy Monitor

A standalone Flask + Neon PostgreSQL application for monthly, project-based billing accuracy monitoring.

## Stack
- Python / Flask
- Neon PostgreSQL
- SQLAlchemy with psycopg 3
- Render deployment

## Local setup
1. Create a virtual environment and install requirements:
   `pip install -r requirements.txt`
2. Set `DATABASE_URL` in your local `.env` file. Never commit credentials.
3. Apply the database schema in Neon SQL Editor using `schema.sql`.
4. Run `python app.py`.

## Render environment variables
- `DATABASE_URL`: Neon pooled PostgreSQL connection string
- `SECRET_KEY`: a long random secret

## Data safety
The initial schema is additive and uses `CREATE TABLE IF NOT EXISTS` and conflict-safe project seeding. It contains no destructive reset, DROP, or TRUNCATE commands. Monthly metrics are stored by project, year, and month. Accuracy percentages are stored as supplied; the internal accuracy formula is intentionally not assumed.
