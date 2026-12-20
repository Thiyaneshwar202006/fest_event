# Tech Fest Pass, Scanner & Certificate System

A lightweight, self-hosted event management system for college tech fests. It handles student workshop registration with email OTP verification, signed QR entry passes, mobile door scanning with offline fallback, post-event feedback, and verifiable PDF attendance certificates.

---

## Features

- **Student Registration (`/`)**:
  - Pick one workshop per session (`FN` Forenoon / `AN` Afternoon) with atomic seat-capacity enforcement (`BEGIN IMMEDIATE` in SQLite).
  - 6-digit email OTP verification (with 10-minute expiry, 5-attempt limit, and 30-second resend cooldown).
  - Optional college email domain restriction (`ALLOWED_EMAIL_DOMAINS`).
  - Pass retrieval using roll number + phone number, plus downloadable signed QR pass (`{pass_id}.{HMAC}`).
- **Staff Door Scanner (`/scan`)**:
  - Runs over HTTPS (`8443`) so mobile browsers allow rear-camera QR scanning.
  - Validates passes in real time (`ADMIT`, `ALREADY USED`, `WRONG WORKSHOP`, `NOT REGISTERED`, `INVALID`) and logs duplicate scan attempts.
  - **Offline resilience**: Polls `/api/roster/{wid}` every 15 seconds and caches the workshop roster in `localStorage`. If the server laptop becomes unreachable (3.5s timeout), the scanner switches to **Offline Mode**, validates locally, queues entries, and syncs automatically when reconnected.
- **Feedback & Certificates (`/my`)**:
  - Students rate workshops they attended (star ratings + comments) to unlock their landscape A4 PDF certificate.
  - Each PDF certificate includes a verification QR code linking to `/verify/{pass_id}/{workshop_id}/{sig}`.
- **Admin Dashboard (`/admin`)**:
  - Live registration and check-in stats per workshop + duplicate scan counter.
  - Edit workshop names, capacities, or `FN` ↔ `AN` sessions (with clash detection and optional email notifications), or swap two workshops atomically.
  - Search students and manually admit lost-phone/damaged-QR cases (logged).
  - Configure fest/college/signatory details, toggle certificate availability, bulk-email feedback links or certificates, and export attendance/feedback CSVs.

---

## Tech Stack

- **Backend**: Python, FastAPI, Uvicorn, SQLite (WAL mode)
- **QR & PDF**: `qrcode[pil]`, `reportlab`
- **TLS / Crypto**: `cryptography` (auto-generated self-signed X.509 cert), HMAC-SHA256 tokens
- **Frontend**: Vanilla HTML/CSS/JS + `html5-qrcode.min.js`

---

## Setup & Running

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure `start.bat` (Windows)

Edit [start.bat](start.bat) before launching:

```bat
set FEST_PIN=4821
set FEST_ADMIN_PIN=9137

REM Gmail example: enable 2-Step Verification and generate a 16-letter App Password
set SMTP_HOST=smtp.gmail.com
set SMTP_PORT=587
set SMTP_USER=youremail@gmail.com
set SMTP_PASS=abcd efgh ijkl mnop

REM Optional: comma-separated allowed domains, e.g. mycollege.edu
set ALLOWED_EMAIL_DOMAINS=
```

> **Note:**
> - Change `FEST_PIN` and `FEST_ADMIN_PIN` before your event.
> - Do not wrap values in quotes in `start.bat`.
> - If `SMTP_HOST`, `SMTP_USER`, or `SMTP_PASS` is left blank (or if you run `python run.py` directly without setting them), the server runs in **dev mode** and prints verification codes/links to the console instead of sending emails.

### 3. Start the server

Double-click `start.bat` or run:

```bash
start.bat
```

`run.py` detects your local LAN IP, generates `cert.pem` and `key.pem` if missing, and starts Uvicorn on port `8443`:

- **Students register**: `https://<your-ip>:8443/`
- **Staff scanner**: `https://<your-ip>:8443/scan`
- **Feedback & certificates**: `https://<your-ip>:8443/my`
- **Admin dashboard**: `https://<your-ip>:8443/admin`

> Because the server uses a self-signed certificate for local HTTPS, browsers will show a security warning the first time—accept/proceed to continue (required by mobile browsers to grant camera access).

---

## Default Seed Data

On first run, `app.py` seeds 4 workshops (250 seats each) into `fest.db`:

| ID | Name | Session |
|----|------|---------|
| `W1` | Workshop 1 - AI & Machine Learning | `FN` |
| `W2` | Workshop 2 - Web Development | `FN` |
| `W3` | Workshop 3 - Cybersecurity | `AN` |
| `W4` | Workshop 4 - IoT & Robotics | `AN` |

After initial creation, edit workshops directly from `/admin`.

---

## Project Files

```text
fest/
├── app.py                  # FastAPI application, SQLite schema, APIs, PDF generator
├── run.py                  # LAN IP detection, self-signed TLS cert setup, Uvicorn runner
├── start.bat               # Windows environment configuration and launcher
├── requirements.txt        # Python dependencies
├── fest.db                 # SQLite database (auto-created on first run)
├── .secret                 # Persisted HMAC signing key (auto-created on first run)
├── cert.pem / key.pem      # Self-signed TLS certificate (auto-created on first run)
└── static/
    ├── register.html       # Student registration & pass view (/)
    ├── scan.html           # Staff QR door scanner (/scan)
    ├── my.html             # Student feedback & certificate download (/my)
    ├── admin.html          # Organizer dashboard (/admin)
    └── html5-qrcode.min.js # Client-side QR scanner library
```
