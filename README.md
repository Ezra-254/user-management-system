# User Management System

FastAPI-based user management and authentication service.

## Setup

1. Create a Python virtual environment and install dependencies:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

2. Set environment variables (create a `.env` file):

```
DATABASE_URL=postgresql://postgres:password@localhost:5432/postgres
SECRET_KEY=change_this_to_a_strong_secret
ACCESS_TOKEN_EXPIRE_MINUTES=120
REFRESH_TOKEN_EXPIRE_DAYS=30
DEFAULT_ADMIN_EMAIL=admin@example.com
DEFAULT_ADMIN_PASSWORD=Admin@1234
```

3. Run the app locally:

```bash
python -m uvicorn user:app --reload --host 0.0.0.0 --port 8000
```

If you don't have PostgreSQL for local development, set `DATABASE_URL` to `sqlite:///./dev.db`.

## Endpoints

- `POST /login` - OAuth2 password flow (form data: `username`, `password`)
- `POST /register` - Create a new user (admin only)
- `POST /refresh` - Refresh access token
- `POST /logout` - Revoke refresh token
- `GET /me` - Get current user
- `GET /admin/users` - List users (admin only)
- `GET /health` - Health check


