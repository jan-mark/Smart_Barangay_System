# Working & Demonstrable System Guide — Smart Barangay System

This guide explains how to launch the Smart Barangay System, verify its health and endpoints, and demonstrate its core features.

---

## 1. Starting the System

Make sure you have completed [`CONFIGURATION.md`](CONFIGURATION.md) first, then run from inside `Smart Barangay/`:

### Option A: Production WSGI Server (Recommended — Waitress)
```powershell
cd "Smart Barangay"
.\venv\Scripts\Activate.ps1
python wsgi.py
```

### Option B: Flask Development Server
```powershell
cd "Smart Barangay"
.\venv\Scripts\Activate.ps1
python main.py
```

The server listens on `http://127.0.0.1:5000` by default (or `0.0.0.0:5000` via `wsgi.py`).

---

## 2. Verifying the Running System

Before opening the UI, verify the server and Supabase connection via `/health`:

```powershell
curl http://127.0.0.1:5000/health
```

Expected `HTTP 200` response:
```json
{"service":"smartbarangay","status":"ok","supabase":{"key_configured":true,"server_configured":true,"url_configured":true}}
```

Other unauthenticated checks:
- `GET http://127.0.0.1:5000/login` → `HTTP 200` (Login page)
- `GET http://127.0.0.1:5000/sw.js` → `HTTP 200` (Service Worker)
- `GET http://127.0.0.1:5000/static/style.css` → `HTTP 200` (Stylesheet)
- `GET http://127.0.0.1:5000/api/sync/status` → `HTTP 401` (Protected API confirms auth guard is active)

---

## 3. Step-by-Step System Demonstration

Open `http://127.0.0.1:5000` in your browser (redirects to `/login`) and demonstrate the following workflows:

1. **Authentication & RBAC**
   - Sign in with your Supabase Admin account (or an Official / Resident account).
   - Notice the sidebar modules dynamically reflect the user's role (`Super Admin (Barangay Captain)`, `Barangay Secretary`, `Barangay Officials`, or Resident) as defined in `rbac_roles.json`.

2. **Dashboard Overview (`/api/dashboard`)**
   - Show live resident totals, unique household counts, verification status breakdown, and age group demographics.

3. **Resident Management (`/api/residents`)**
   - Register a new resident, edit an existing resident record, and filter/search residents.

4. **Document Requests & PDF Certificates (`/api/documents`)**
   - Submit a resident or walk-in document request (e.g., *Barangay Clearance*, *Certificate of Indigency*, *Certificate of Residency*, or *Business Clearance*).
   - Approve the request and click to download the generated official PDF certificate (`/api/documents/<id>/certificate.pdf`).

5. **Community Concerns & Appointments (`/api/concerns`)**
   - Submit a concern report, update its status as an official/admin, and schedule an appointment.

6. **Field Surveys (`/api/surveys/overview`)**
   - View or create survey campaigns and submit survey responses.

7. **Announcements & Weather Alerts (`/api/announcements`, `/api/weather`, `/api/weather-alerts`)**
   - Publish a barangay announcement, view live weather conditions, broadcast a weather advisory, or query the Weather AI Assistant (if an AI API key is configured).

8. **Reports & CSV Exports (`/api/reports/<name>`)**
   - Export CSV reports for `residents`, `documents`, `concerns`, `demographics`, `weather-alerts`, or `audit`.

9. **Offline Sync Resilience (`/api/sync/status`, `/api/sync/run`)**
   - Local SQLite persistence (`offline_sync.db`) and browser service worker (`sw.js`) cache records and queue offline mutations for automatic sync when connectivity returns.
