# FireWatch — RCBC Bank (Academic Prototype)

A Flask + SQLite starter application for an **academic/demo** FireWatch extinguisher inspection and location-monitoring system.

## Features
- Database-backed role-based access control for Administrator, Safety Officer, Auditor, and Field Reporter
- Dashboard cards, status summary, unresolved alerts, recent inspections
- Extinguisher register/search/filter with Safety Officer-only create/edit
- Digital inspection records and 30-day next-inspection calculation
- Alert acknowledgement, reports, activity log, and administrator user management
- Password hashing, parameterized SQL, CSRF token on POST forms, secure-ish session defaults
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

## RBAC and audit behavior
- `roles`, `permissions`, and `role_permissions` are normalized tables. `users.role_id` is the authoritative role relationship; the legacy role label is retained for existing templates and data.
- Administrators manage accounts and settings permissions but cannot create or update operational extinguisher, inspection, or alert records. Safety Officers own operational writes and can export reports. Auditors can read/export every seeded module but have no create, update, or delete grants. Field Reporter permissions are scoped to own incident submissions and assigned checklist completion.
- Route guards use the reusable `require_permission("resource:action")` decorator (or `enforce_permission` for routes whose GET/POST permissions differ). Unauthorized calls return 403 with the missing permission.
- Successful state changes and exports are recorded in `audit_logs` with actor, action, resource, timestamp, and before/after request data. Password fields and CSRF tokens are excluded. SQLite triggers reject every update or delete against both audit log tables, regardless of application role.
- The current starter app implements extinguisher, inspection, alert, user-access, report, and audit-log routes. Incident, checklist, CAPA, and system-settings permissions are seeded for those modules when added; this repository does not yet include their data models or routes.

## Important scope and safety notes
- Seed data is fictional and uses “RCBC Demo Branch”; this is not an official RCBC system and is not connected to RCBC infrastructure.
- This starter app does **not** connect to real IoT brackets, SMS/email gateways, or bank identity systems. Sensor reports and notifications need a separately designed, authenticated integration.
- A dashboard status is not proof that a real extinguisher is safe. Keep required physical inspections and applicable fire-safety procedures in place.
- Before real institutional use, arrange security review, access control review, encrypted transport, backups, audit retention, monitoring, deployment hardening, and approval from the bank. Do not put real branch layouts or security-sensitive details into a public demo.
- `debug=True` is for local development only. Use a production WSGI server and `debug=False` for deployment.
