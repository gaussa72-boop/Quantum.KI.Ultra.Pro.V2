# AUREALIS — LIFE MATRIX Ω

Flower-of-Life-inspired multi-agent AI concept with a Python Flask backend.

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://localhost:10000.

## Render
- Runtime: Python
- Build: `pip install -r requirements.txt`
- Start: `gunicorn app:app`
- Health: `/health`
- Region: Frankfurt

## API
- `GET /health`
- `GET /api/agents`
- `POST /api/think` with JSON `{"prompt":"..."}`
- `GET /api/library`
- `POST /api/library` with JSON `{"topic":"...","content":"..."}`
- `POST /api/feedback`

The QUANTUM module is a transparent probabilistic heuristic, not quantum hardware. The app does not claim subjective consciousness or autonomous self-modification. Knowledge writes are explicit and auditable. SQLite defaults to `/tmp`; configure `MEMORY_DB_PATH` on a persistent Render disk or use an external database for durable memory.
