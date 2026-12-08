# Configuration Instructions — Smart Barangay System

This guide covers environment setup, Supabase database initialization, and server configuration for the Smart Barangay System.

---

## 1. Virtual Environment Setup

Open a terminal inside the `Smart Barangay/` directory:

**Windows (PowerShell):**
```powershell
cd "Smart Barangay"
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**macOS / Linux:**
```bash
cd "Smart Barangay"
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
```

---

## 2. Environment Variables (`.env`)

Copy the template [`Smart Barangay/.env.example`](Smart%20Barangay/.env.example) to `Smart Barangay/.env`:

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```

**macOS / Linux:**
```bash
cp .env.example .env
```

Edit `Smart Barangay/.env` and configure the variables below:

### Required Variables

| Variable | Description |
| :--- | :--- |
| `SUPABASE_URL` | Your Supabase Project URL (e.g., `https://your-project-ref.supabase.co`) |
| `SUPABASE_SERVICE_ROLE_KEY` | Your Supabase `service_role` (or `sb_secret_...`) key from **Project Settings → API**. Keep this server-side only; never expose it to browser JavaScript or commit `.env`. |

### Server & Session Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FLASK_SECRET_KEY` | Derived / dev fallback | Long random hex string for signing Flask session cookies (recommended for production) |
| `FLASK_HOST` | `127.0.0.1` (`0.0.0.0` in `wsgi.py`) | Host interface to bind |
| `PORT` | `5000` | Listening port |
| `FLASK_DEBUG` | `false` | Set `true` only during local development |
| `FLASK_SESSION_SECURE` | `false` | Set `true` when served over HTTPS (automatically enabled on Vercel) |

### Optional Integration Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SMTP_EMAIL` | *(empty)* | Sender email for OTPs, password recovery, and document/payment notifications |
| `SMTP_PASSWORD` | *(empty)* | SMTP app password |
| `SECURITY_ALERT_EMAIL` | `SMTP_EMAIL` | Recipient email for security alert notifications |
| `GEMINI_API_KEY` | *(empty)* | Google Gemini API key for `/api/weather/ai-assistant` |
| `GROQ_API_KEY` | *(empty)* | Groq API key fallback for `/api/weather/ai-assistant` |
| `OPENAI_API_KEY` | *(empty)* | OpenAI API key fallback for `/api/weather/ai-assistant` |

---

## 3. Supabase Database & Initial Admin Setup

For detailed screenshots and troubleshooting, see [`Smart Barangay/SUPABASE_SETUP.md`](Smart%20Barangay/SUPABASE_SETUP.md).

1. Open your Supabase project's **SQL Editor** and run the full contents of [`Smart Barangay/supabase_schema.sql`](Smart%20Barangay/supabase_schema.sql). This creates all tables (`residents`, `documents`, `concerns`, `announcements`, `weather_alerts`, `profiles`, etc.), RLS policies, schema migrations, and seed records.
2. Open **Authentication → Providers → Email** and ensure Email authentication is enabled.
3. Open **Authentication → Users → Add user**, create your first Super Admin account (enable **Auto Confirm User**), and copy the generated user UUID.
4. Insert the admin profile in **SQL Editor**:
   ```sql
   insert into public.profiles (id, email, full_name, role)
   values ('PASTE-AUTH-USER-UUID-HERE', 'admin@example.com', 'System Administrator', 'super_admin');
   ```
5. Once signed in, additional **Barangay Officials** and **Residents** can be registered directly through the web application's account management UI.

---

## 4. Deployment Configuration

- **Vercel**: Uses [`Smart Barangay/vercel.json`](Smart%20Barangay/vercel.json) and [`Smart Barangay/api/index.py`](Smart%20Barangay/api/index.py). Set the Vercel **Root Directory** to `Smart Barangay`, configure `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `FLASK_SECRET_KEY`, `FLASK_SESSION_SECURE=true`, and `FLASK_DEBUG=false` in Vercel Environment Variables, then deploy.
- **Traditional Server**: Use [`Smart Barangay/wsgi.py`](Smart%20Barangay/wsgi.py) behind a reverse proxy (Nginx/Caddy) with HTTPS and `FLASK_SESSION_SECURE=true`.
