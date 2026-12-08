# Dependency List — Smart Barangay System

This document lists the exact runtime and package dependencies required by the Smart Barangay System, matching [`Smart Barangay/requirements.txt`](Smart%20Barangay/requirements.txt) and [`Smart Barangay/pyproject.toml`](Smart%20Barangay/pyproject.toml).

---

## 1. System & Runtime Prerequisites

| Requirement | Version / Details | Notes |
| :--- | :--- | :--- |
| **Python** | `>= 3.12` | `.python-version` specifies `3.12`; verified working on Python `3.14` |
| **Supabase Project** | PostgreSQL + Supabase Auth | Required for database storage and authentication |
| **SQLite** | Built into Python (`sqlite3`) | Used by `offline_sync_store.py` (`offline_sync.db`) |

---

## 2. Python Package Dependencies

### Required Core Packages

| Package | Version Constraint | Where Used | Purpose |
| :--- | :--- | :--- | :--- |
| `Flask` | `>=3.0,<4.0` | `main.py` | Web framework, HTTP routing, session cookies, Jinja2 templates |
| `supabase` | `>=2.0,<3.0` | `supabase_repository.py` | Server-side Supabase PostgreSQL, Auth, and Admin client |
| `python-dotenv` | `>=1.0,<2.0` | `supabase_repository.py` | Loads `.env` environment variables on startup |
| `waitress` | `>=3.0,<4.0` | `wsgi.py` | Cross-platform production WSGI server (Windows/Linux/macOS) |
| `reportlab` | `>=4.0,<5.0` | `main.py` | Generates official PDF certificates (`/api/documents/<id>/certificate.pdf`) |
| `httpx` | `>=0.27,<1.0` | `main.py` | HTTP client for weather data and optional AI assistant requests |

### Platform-Specific Packages

| Package | Version Constraint | Platform Condition | Purpose |
| :--- | :--- | :--- | :--- |
| `tzdata` | `>=2024.1` | `sys_platform == "win32"` | Provides IANA timezone database (`Asia/Manila`) for `zoneinfo` on Windows |
| `gunicorn` | `>=21.0` | `sys_platform != "win32"` | Optional production WSGI server for Linux/Unix deployments |

---

## 3. Optional External Services

These are **not** required to run the core system, but enable extra features when configured in `.env`:

- **SMTP Email Server** (`SMTP_EMAIL`, `SMTP_PASSWORD`) — Enables login OTP emails, password recovery OTPs, security alert emails, and document/payment email notifications.
- **Weather AI Assistant API** (`GEMINI_API_KEY`, `GROQ_API_KEY`, or `OPENAI_API_KEY`) — Enables AI-powered responses in `/api/weather/ai-assistant` (checked in order: Gemini → Groq → OpenAI).

---

## 4. Installation Command

From inside `Smart Barangay/`:

```powershell
python -m pip install -r requirements.txt
```
