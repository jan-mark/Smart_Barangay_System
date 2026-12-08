# Smart Barangay System

A web-based Barangay Management and Resident Services System built with **Flask**, **Supabase (PostgreSQL + Auth)**, **ReportLab**, and an **SQLite-backed offline sync store** (`offline_sync.db`) with service worker support (`sw.js`).

All Supabase operations run server-side through Flask (`supabase_repository.py`); browser clients communicate only with the Flask API and never receive the Supabase `service_role` key.

---

## Documentation Index

| Document | Description |
| :--- | :--- |
| **[`CONFIGURATION.md`](CONFIGURATION.md)** | Virtual environment setup, `.env` configuration, Supabase schema & admin setup, and deployment notes |
| **[`DEPENDENCIES.md`](DEPENDENCIES.md)** | Exact Python runtime requirements, package list, and optional external integrations |
| **[`DEMO_GUIDE.md`](DEMO_GUIDE.md)** | How to run, verify (`/health`), and demonstrate all system features |
| **[`Smart Barangay/SUPABASE_SETUP.md`](Smart%20Barangay/SUPABASE_SETUP.md)** | Detailed Supabase SQL setup and Vercel deployment walkthrough |

---

## System Capabilities

- **Role-Based Access Control (RBAC)**: Configurable roles (`Super Admin (Barangay Captain)`, `Barangay Secretary`, `Barangay Officials`, and Resident accounts) across 10 modules (`Dashboard`, `Residents`, `Field Surveys`, `Manage Officials`, `Documents`, `Concerns`, `Announcements`, `Weather & Alerts`, `Reports`, `Settings`).
- **Authentication & Security**: Supabase Auth email/password sign-in, optional email OTP verification & password recovery, session keepalive, account lockout/unlock, and security audit logging.
- **Resident & Household Management**: Full CRUD for resident profiles (`RES-XXX`), household grouping, verification statuses (`Verified`, `Pending`, `Inactive`), and demographics.
- **Document Requests & PDF Certificates**: Resident and walk-in document requests (`Barangay Clearance`, `Certificate of Indigency`, `Certificate of Residency`, `Business Clearance`), payment handling, AI governance review, and ReportLab PDF certificate generation (`/api/documents/<id>/certificate.pdf`).
- **Community Concerns & Appointments**: Resident concern reporting, department-scoped official triage, status updates, and appointment scheduling.
- **Field Surveys, Announcements & Weather Alerts**: Survey campaigns/responses, public announcements, live weather monitoring, emergency advisories, and optional AI weather assistant.
- **Reports & Offline Sync**: CSV exports (`residents`, `documents`, `concerns`, `demographics`, `weather-alerts`, `audit`) and SQLite + service worker offline caching/sync.

---

## Project Structure

```text
Smart-Barangay-main/
├── README.md                               # Project overview & documentation index
├── CONFIGURATION.md                        # Environment, Supabase, & deployment configuration
├── DEPENDENCIES.md                         # Exact dependency list
├── DEMO_GUIDE.md                           # Running & demonstrating the system
├── docs/                                   # Manuscript, SRS, and architecture diagrams
└── Smart Barangay/                         # Application root
    ├── main.py                             # Flask application, routes, RBAC, PDF & AI handlers
    ├── wsgi.py                             # Production Waitress WSGI entrypoint
    ├── api/index.py                        # Vercel Python serverless entrypoint
    ├── supabase_repository.py              # Server-side Supabase client & offline fallback logic
    ├── offline_sync_store.py               # Thread-safe SQLite cache & sync queue
    ├── time_utils.py                       # Asia/Manila timezone utilities
    ├── supabase_schema.sql                 # PostgreSQL schema, RLS policies, & seed data
    ├── SUPABASE_SETUP.md                   # Detailed Supabase & Vercel guide
    ├── .env.example                        # Environment variable template
    ├── requirements.txt                    # Python dependencies (pip)
    ├── pyproject.toml                      # Project metadata & dependencies
    ├── vercel.json                         # Vercel deployment configuration
    ├── rbac_roles.json                     # Default RBAC role definitions
    ├── templates/                          # HTML templates (login.html, dashboard.html)
    └── public/static/                      # CSS, JS (live-clock, offline-sync, sw.js), and images
```

---

## Quick Start

1. **Install dependencies**: See [`DEPENDENCIES.md`](DEPENDENCIES.md).
2. **Configure `.env` and Supabase**: See [`CONFIGURATION.md`](CONFIGURATION.md).
3. **Run and demonstrate**: See [`DEMO_GUIDE.md`](DEMO_GUIDE.md).
