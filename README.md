# FireWatch — RCBC Bank (Academic Prototype)

A Flask + SQLite starter application for an **academic/demo** FireWatch extinguisher inspection and location-monitoring system.

## Features
- Database-backed role-based access control for Administrator, Safety Officer, Auditor, and Field Reporter
- Dashboard cards, status summary, unresolved alerts, recent inspections
- Extinguisher register/search/filter with Safety Officer-only create/edit
- Digital inspection records and 30-day next-inspection calculation
- Alert acknowledgement, reports, activity log, and administrator user management
- Password hashing, parameterized SQL, CSRF token on POST forms, secure-ish session defaults
- Email verification for accounts with email addresses and email notifications for safety alerts
- Granular permissions, CSV exports, and append-only audit logging
- Responsive interface for phone and desktop

## Run locally
1. Install Python 3.10 or newer.
2. In this folder, create a virtual environment (recommended):
   - Windows: `py -m venv .venv` then `.venv\\Scripts\\activate`
   - macOS/Linux: `python3 -m venv .venv` then `source .venv/bin/activate`
3. Install dependencies: `pip install -r requirements.txt`
4. Run: `python app.py`
5. Open `http://127.0.0.1:5000`

Demo account:
- Username: `admin`
- Password: `ChangeMe123!`

**Change the demo password and set a strong random `SECRET_KEY` before any shared deployment.** The demo account is created only when the database has no users. To reset the demo database, stop the app and delete `firewatch.db`, then run again.

## Email verification and alert notifications
- Copy `.env.example` to `.env`, replace the example values with your email provider's SMTP settings, and restart FireWatch. `MAIL_PORT` defaults to `587`; `MAIL_USE_TLS` defaults to `true`. For implicit TLS, set `MAIL_USE_SSL=true` and `MAIL_USE_TLS=false`. If the provider requires authentication, set both `MAIL_USERNAME` and `MAIL_PASSWORD`. Never commit `.env` or share its password.
- Without valid SMTP settings, FireWatch cannot send verification or alert emails. Delivery errors are logged; verification pages show a resend action after SMTP is corrected.
- Administrators supply an email address when creating an account. FireWatch sends a one-time verification link that expires after 24 hours; accounts with a pending email cannot sign in until verified. Existing accounts without an email remain accessible and show an email-status notice until an administrator adds one.
- Users can request a password reset by verified email from the sign-in page. Reset links are single-use, expire after one hour, and are sent only for active accounts; the response does not disclose whether an address is registered. Requests are briefly rate-limited per account.
- New safety alerts are emailed to all users with verified email addresses. SMTP delivery failures are logged and surfaced when an administrator sends verification messages.

## RBAC and audit behavior
- `roles`, `permissions`, and `role_permissions` are normalized tables. `users.role_id` is the authoritative role relationship; the legacy role label is retained for existing templates and data.
- Administrators manage accounts and settings permissions but cannot create or update operational extinguisher, inspection, or alert records. Safety Officers own operational writes and can export reports. Auditors can read/export every seeded module but have no create, update, or delete grants. Field Reporter permissions are scoped to own incident submissions and assigned checklist completion.
- Route guards use the reusable `require_permission("resource:action")` decorator (or `enforce_permission` for routes whose GET/POST permissions differ). Unauthorized calls return 403 with the missing permission.
- Successful state changes and exports are recorded in `audit_logs` with actor, action, resource, timestamp, and before/after request data. Password fields and CSRF tokens are excluded. SQLite triggers reject every update or delete against both audit log tables, regardless of application role.
- Deleting a user deactivates and anonymizes the account instead of physically removing it, preserving immutable audit history while revoking sign-in access.
- The current starter app implements extinguisher, inspection, alert, user-access, report, and audit-log routes. Incident, checklist, CAPA, and system-settings permissions are seeded for those modules when added; this repository does not yet include their data models or routes.

## Important scope and safety notes
- Seed data is fictional and uses “RCBC Demo Branch”; this is not an official RCBC system and is not connected to RCBC infrastructure.
- This starter app does **not** connect to real IoT brackets, SMS gateways, or bank identity systems. Sensor reports need a separately designed, authenticated integration. Email messages require the SMTP configuration described above.
- A dashboard status is not proof that a real extinguisher is safe. Keep required physical inspections and applicable fire-safety procedures in place.
- Before real institutional use, arrange security review, access control review, encrypted transport, backups, audit retention, monitoring, deployment hardening, and approval from the bank. Do not put real branch layouts or security-sensitive details into a public demo.
- `debug=True` is for local development only. Use a production WSGI server and `debug=False` for deployment.

## Sensor web heartbeat (optional)
Set `SENSOR_API_KEY` to a secret value and send authenticated POST requests to `/api/sensors/heartbeat`. The dashboard shows **Connected** after a heartbeat received within the last 90 seconds, **Not connected** when it becomes stale, or **Unavailable** when the integration key is not configured.

Example:

```text
POST /api/sensors/heartbeat
X-Sensor-Key: <SENSOR_API_KEY>
Content-Type: application/json

{"sensor_id":"bracket-001"}
```

Heartbeat state is held in the application process, so it resets when the app restarts or when running across multiple workers. Production deployments should replace this with shared authenticated storage.

## ESP32 live report API
The live report endpoint is `https://firewatchproj.vercel.app/api/report`. It accepts `POST` requests with `Content-Type: application/json` and does not require browser CSRF or an API header for hardware compatibility.

The ESP32 payload contract is:

```json
{
  "bracket": "BR-001",
  "location": "Branch lobby",
  "tag": "none",
  "weight": 7.0,
  "tilt": 0.0,
  "removed": false,
  "status": "Normal",
  "daysSinceInspection": 0,
  "time": 1700000000
}
```

Supported status values are `Normal`, `Removed`, `Tampered`, `Undercharged`, and `Inspection due`. `Inspection due` is normalized to the website value `Needs Inspection`. `time` should be Unix seconds; zero or millisecond timestamps are accepted as a fallback.

The ESP32 must use HTTPS directly, not the placeholder HTTP URL. A drop-in API client example is available in [firmware/firewatch_esp32_api.ino](/D:/FireWatch-main_2/FireWatch-main/firmware/firewatch_esp32_api.ino). It uses `WiFiClientSecure`, an 8-second timeout, and `setInsecure()` for development. Replace `setInsecure()` with the certificate CA for production certificate verification.

Vercel deployment: ensure `vercel.json` and `api/index.py` are deployed, and configure `DATABASE_URL` and `SECRET_KEY` in the Vercel production environment. `/api/report` is public for hardware requests; if Vercel Deployment Protection or Password Protection is enabled, unauthenticated hardware requests can still be blocked even if the Flask route is reachable.
