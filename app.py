import os, re, sqlite3, secrets, json, csv, io, hashlib, smtplib
from email.message import EmailMessage
from email.utils import parseaddr
from datetime import datetime, date, timedelta, timezone
from functools import wraps
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort, make_response
from werkzeug.security import generate_password_hash, check_password_hash

try:  # Only needed when DATABASE_URL points the app at Supabase / Postgres.
    import psycopg
    from psycopg.adapt import Loader as _PgLoader
except ImportError:  # SQLite-only local installs and the unit tests
    psycopg = None
    _PgLoader = object

APP_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(APP_DIR, ".env"))
DB_PATH = os.path.join(APP_DIR, "firewatch.db")

# With DATABASE_URL set (Vercel + Supabase) the app uses Postgres. Without it,
# the app falls back to the local SQLite file, which is what the tests use.
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_POSTGRES = bool(DATABASE_URL)
if os.environ.get("VERCEL") and not USE_POSTGRES:
    raise RuntimeError(
        "DATABASE_URL is not set. Add your Supabase connection string to the "
        "Vercel project's Environment Variables and redeploy."
    )

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "replace-this-development-secret-key")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.environ.get("VERCEL")),
)

STATUSES = ["Normal", "Needs Inspection", "Undercharged", "Removed", "Tampered", "Offline"]
INSPECTION_RESULTS = ["Normal", "Undercharged", "Damaged / Needs Servicing", "Removed"]
USER_ROLES = ("Administrator", "Safety Officer", "Auditor", "Field Reporter")
MINIMUM_WEIGHT_KG = 5.8
SENSOR_HEARTBEAT_TIMEOUT_SECONDS = 90
sensor_heartbeats = {}


class EmailConfigurationError(RuntimeError):
    pass


def min_weight_for_type(_extinguisher_type):
    return MINIMUM_WEIGHT_KG


@app.template_filter('format_alert_time')
def format_alert_time(value):
    if not value:
        return '—'
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return value
    hour = int(dt.strftime('%I'))
    return f"{dt.strftime('%b')} {dt.day}, {dt.year} · {hour}:{dt.strftime('%M')} {dt.strftime('%p')}"


def alert_state_from_row(row):
    if row["state"] == "Resolved":
        return "Resolved"
    if row["state"] == "Acknowledged" or row["acknowledged"] == 1 or row["acknowledged_by"]:
        return "Acknowledged"
    return "Open"


def is_valid_email(value):
    address = parseaddr(value)[1]
    return address == value and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value) is not None


def send_email(recipient, subject, body):
    host = os.environ.get("MAIL_SERVER")
    sender = os.environ.get("MAIL_DEFAULT_SENDER")
    missing_settings = [
        setting
        for setting, value in (
            ("MAIL_SERVER", host),
            ("MAIL_DEFAULT_SENDER", sender),
        )
        if not value
    ]
    if missing_settings:
        raise EmailConfigurationError(
            "Email is not configured. Set " + " and ".join(missing_settings) + " in .env."
        )

    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)

    try:
        port = int(os.environ.get("MAIL_PORT", "587"))
    except ValueError as error:
        raise ValueError("MAIL_PORT must be a valid TCP port number.") from error
    if not 1 <= port <= 65535:
        raise ValueError("MAIL_PORT must be between 1 and 65535.")

    username = os.environ.get("MAIL_USERNAME")
    password = os.environ.get("MAIL_PASSWORD")
    if username and not password:
        raise EmailConfigurationError("MAIL_PASSWORD is required when MAIL_USERNAME is set.")
    use_ssl = os.environ.get("MAIL_USE_SSL", "").lower() == "true"
    use_tls = os.environ.get("MAIL_USE_TLS", "true").lower() == "true"
    smtp_class = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    with smtp_class(host, port, timeout=15) as smtp:
        if use_tls and not use_ssl:
            smtp.starttls()
        if username:
            smtp.login(username, password or "")
        smtp.send_message(message)


def create_email_verification(conn, user_id, email):
    token = secrets.token_urlsafe(32)
    conn.execute(
        """UPDATE users
           SET email=?, email_verified=0, email_verification_token_hash=?,
               email_verification_expires_at=?
           WHERE id=?""",
        (
            email,
            hashlib.sha256(token.encode("utf-8")).hexdigest(),
            (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(timespec="seconds"),
            user_id,
        ),
    )
    return token


def send_verification_email(email, token):
    verification_url = url_for("verify_email", token=token, _external=True)
    send_email(
        email,
        "Verify your FireWatch email address",
        f"Verify your email address within 24 hours: {verification_url}",
    )


def send_alert_notifications(conn, alert_ids):
    if not alert_ids:
        return
    recipients = conn.execute(
        """SELECT email FROM users
           WHERE is_active=1 AND email IS NOT NULL AND email_verified=1"""
    ).fetchall()
    for alert_id in alert_ids:
        alert = conn.execute(
            """SELECT a.alert_type, a.message, e.unit_code, e.location, e.floor
               FROM alerts a JOIN extinguishers e ON e.id=a.extinguisher_id
               WHERE a.id=?""",
            (alert_id,),
        ).fetchone()
        if not alert:
            continue
        body = (
            f"FireWatch safety alert: {alert['alert_type']}\n"
            f"Unit: {alert['unit_code']}\n"
            f"Location: {alert['floor']} - {alert['location']}\n"
            f"Details: {alert['message']}"
        )
        for recipient in recipients:
            try:
                send_email(
                    recipient["email"],
                    f"FireWatch status alert: {alert['alert_type']}",
                    body,
                )
            except (OSError, RuntimeError, ValueError, smtplib.SMTPException):
                app.logger.exception("Could not deliver a FireWatch status alert email.")


def ensure_status_alerts(conn):
    alert_messages = {
        "Undercharged": "Extinguisher weight is below the minimum.",
        "Removed": "Extinguisher is not secured in its bracket.",
    }
    units = conn.execute(
        "SELECT id, status FROM extinguishers WHERE status IN ('Undercharged', 'Removed')"
    ).fetchall()
    created_alert_ids = []

    for unit in units:
        existing_alerts = conn.execute(
            "SELECT * FROM alerts WHERE extinguisher_id=? AND alert_type=?",
            (unit["id"], unit["status"]),
        ).fetchall()
        if any(alert_state_from_row(alert) != "Resolved" for alert in existing_alerts):
            continue

        cursor = conn.execute(
            "INSERT INTO alerts(extinguisher_id,alert_type,message,created_at,state) VALUES(?,?,?,?,?)",
            (
                unit["id"],
                unit["status"],
                alert_messages[unit["status"]],
                datetime.now().isoformat(timespec="minutes"),
                "Open",
            ),
        )
        created_alert_ids.append(cursor.lastrowid)

    return created_alert_ids


def derive_extinguisher_fields(extinguisher_type, last_inspection, bracket_id, current_weight=None):
    minimum_weight = min_weight_for_type(extinguisher_type)
    next_inspection = None
    if last_inspection:
        next_inspection = (date.fromisoformat(last_inspection) + timedelta(days=30)).isoformat()

    if not bracket_id or not str(bracket_id).strip():
        status = "Removed"
    elif current_weight is not None and float(current_weight) < minimum_weight:
        status = "Undercharged"
    elif not last_inspection or (next_inspection and date.fromisoformat(next_inspection) < date.today()):
        status = "Needs Inspection"
    else:
        status = "Normal"

    return {
        "minimum_weight": minimum_weight,
        "next_inspection": next_inspection,
        "current_weight": None if current_weight is None else float(current_weight),
        "status": status,
    }


# --------------------------------------------------------------------------
# Postgres (Supabase) support
#
# The routes were written for SQLite (``?`` placeholders, sqlite3.Row rows,
# 0/1 flags, ISO-string dates). PgConnection wraps psycopg so those routes
# run unchanged against Postgres: it translates the SQL and returns rows and
# values in the shapes the routes already expect.
# --------------------------------------------------------------------------
if psycopg is not None:
    DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError)
else:
    DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError,)

_TABLES_WITH_ID = {"users", "extinguishers", "inspections", "alerts", "audit_logs", "activity_logs"}
_BOOL_FLAG_SQL = re.compile(r"\b(is_active|email_verified|acknowledged)\s*(=|!=|<>)\s*([01])\b")
_NOCASE_SQL = re.compile(r"([\w.]+)\s*=\s*\?\s+COLLATE\s+NOCASE", re.IGNORECASE)
_INSERT_SQL = re.compile(r"\s*INSERT\s+INTO\s+(\w+)", re.IGNORECASE)


def translate_sql_for_postgres(sql, has_params=True):
    """Return (postgres_sql, wants_returning_id) for a SQLite-style statement."""
    sql = _BOOL_FLAG_SQL.sub(
        lambda m: f"{m.group(1)} {m.group(2)} {'TRUE' if m.group(3) == '1' else 'FALSE'}", sql
    )
    sql = _NOCASE_SQL.sub(r"LOWER(\1) = LOWER(?)", sql)
    sql = re.sub(r"\bLIKE\b", "ILIKE", sql)  # SQLite LIKE ignores case; Postgres LIKE does not
    wants_id = False
    insert = _INSERT_SQL.match(sql)
    if insert and insert.group(1).lower() in _TABLES_WITH_ID and "RETURNING" not in sql.upper():
        sql = sql.rstrip().rstrip(";") + " RETURNING id"
        wants_id = True
    if has_params:
        sql = sql.replace("%", "%%").replace("?", "%s")
    return sql, wants_id


class PgRow:
    """Row that behaves like sqlite3.Row: row[0], row["name"], dict(row), iteration."""

    __slots__ = ("_keys", "_values")

    def __init__(self, keys, values):
        self._keys = keys
        self._values = values

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self._values[key]
        try:
            return self._values[self._keys.index(key)]
        except ValueError:
            raise IndexError("No item with that key") from None

    def keys(self):
        return list(self._keys)

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)


def _pg_row_factory(cursor):
    keys = [column.name for column in cursor.description] if cursor.description else []
    return lambda values: PgRow(keys, values)


class _PgDateLoader(_PgLoader):
    """date -> 'YYYY-MM-DD' (the routes treat dates as ISO strings)."""

    def load(self, data):
        return bytes(data).decode()


class _PgTimestampLoader(_PgLoader):
    """timestamp -> 'YYYY-MM-DDTHH:MM:SS' (ISO string, like the SQLite data)."""

    def load(self, data):
        return bytes(data).decode().replace(" ", "T", 1)


class _PgNumericLoader(_PgLoader):
    def load(self, data):
        return float(bytes(data))


class _PgBoolLoader(_PgLoader):
    """boolean -> 1/0 (the routes compare flags with 1/0)."""

    def load(self, data):
        return 1 if bytes(data) == b"t" else 0


class _PgTextLoader(_PgLoader):
    def load(self, data):
        return bytes(data).decode()


class PgCursor:
    def __init__(self, cursor, wants_id):
        self._cursor = cursor
        self.lastrowid = None
        if wants_id:
            row = cursor.fetchone()
            self.lastrowid = row[0] if row else None

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    def __iter__(self):
        return iter(self._cursor.fetchall())


class PgConnection:
    def __init__(self, url):
        if psycopg is None:
            raise RuntimeError(
                "DATABASE_URL is set but psycopg is not installed. "
                "Add 'psycopg[binary]' to requirements.txt."
            )
        # prepare_threshold=None: Supabase's transaction pooler (port 6543)
        # does not support prepared statements.
        self._conn = psycopg.connect(
            url, row_factory=_pg_row_factory, prepare_threshold=None, connect_timeout=10
        )
        adapters = self._conn.adapters
        adapters.register_loader("date", _PgDateLoader)
        adapters.register_loader("timestamp", _PgTimestampLoader)
        adapters.register_loader("numeric", _PgNumericLoader)
        adapters.register_loader("bool", _PgBoolLoader)
        adapters.register_loader("json", _PgTextLoader)
        adapters.register_loader("jsonb", _PgTextLoader)

    def execute(self, sql, params=None):
        has_params = params is not None and len(params) > 0
        sql, wants_id = translate_sql_for_postgres(sql, has_params)
        cursor = self._conn.cursor()
        cursor.execute(sql, tuple(params) if has_params else None)
        return PgCursor(cursor, wants_id)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


def parse_utc(value):
    """Parse a stored timestamp as an aware UTC datetime (Postgres returns naive ones)."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def db():
    if "db" not in g:
        if USE_POSTGRES:
            g.db = PgConnection(DATABASE_URL)
        else:
            g.db = sqlite3.connect(DB_PATH)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(_=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS roles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      role_key TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL UNIQUE
    );
    CREATE TABLE IF NOT EXISTS permissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT NOT NULL UNIQUE
    );
    CREATE TABLE IF NOT EXISTS role_permissions (
      role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
      permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
      PRIMARY KEY (role_id, permission_id)
    );
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'Safety Officer',
      role_id INTEGER REFERENCES roles(id), email TEXT,
      email_verified INTEGER NOT NULL DEFAULT 0,
      email_verification_token_hash TEXT,
      email_verification_expires_at TEXT,
      password_reset_token_hash TEXT,
      password_reset_expires_at TEXT,
      password_reset_requested_at TEXT,
      is_active INTEGER NOT NULL DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS extinguishers (
      id INTEGER PRIMARY KEY AUTOINCREMENT, unit_code TEXT UNIQUE NOT NULL,
      building TEXT NOT NULL, floor TEXT NOT NULL, location TEXT NOT NULL,
      extinguisher_type TEXT NOT NULL DEFAULT 'ABC Dry Chemical',
      last_inspection TEXT, next_inspection TEXT, status TEXT NOT NULL DEFAULT 'Normal',
      weight_kg REAL DEFAULT 0, min_weight_kg REAL DEFAULT 0, bracket_id TEXT DEFAULT '',
      notes TEXT DEFAULT '', updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS inspections (
      id INTEGER PRIMARY KEY AUTOINCREMENT, extinguisher_id INTEGER NOT NULL,
      inspector TEXT NOT NULL, inspection_date TEXT NOT NULL, result TEXT NOT NULL,
      measured_weight REAL, notes TEXT DEFAULT '', FOREIGN KEY(extinguisher_id) REFERENCES extinguishers(id)
    );
    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT, extinguisher_id INTEGER NOT NULL,
      alert_type TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL,
      acknowledged INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'Open',
      acknowledged_by TEXT, acknowledged_at TEXT, resolved_at TEXT,
      FOREIGN KEY(extinguisher_id) REFERENCES extinguishers(id)
    );
    CREATE TABLE IF NOT EXISTS activity_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
      action TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      actor_username TEXT NOT NULL,
      action TEXT NOT NULL,
      resource TEXT NOT NULL,
      created_at TEXT NOT NULL,
      previous_vs_new_values TEXT,
      legacy_activity_id INTEGER
    );
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
    BEFORE UPDATE ON audit_logs
    BEGIN SELECT RAISE(ABORT, 'audit logs are immutable'); END;
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
    BEFORE DELETE ON audit_logs
    BEGIN SELECT RAISE(ABORT, 'audit logs are immutable'); END;
    CREATE TRIGGER IF NOT EXISTS activity_logs_no_update
    BEFORE UPDATE ON activity_logs
    BEGIN SELECT RAISE(ABORT, 'activity logs are immutable'); END;
    CREATE TRIGGER IF NOT EXISTS activity_logs_no_delete
    BEFORE DELETE ON activity_logs
    BEGIN SELECT RAISE(ABORT, 'activity logs are immutable'); END;
    """)
    user_columns = [row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()]
    if "role_id" not in user_columns:
        conn.execute("ALTER TABLE users ADD COLUMN role_id INTEGER REFERENCES roles(id)")
    for column_name, column_sql in {
        "email": "TEXT",
        "email_verified": "INTEGER NOT NULL DEFAULT 0",
        "email_verification_token_hash": "TEXT",
        "email_verification_expires_at": "TEXT",
        "password_reset_token_hash": "TEXT",
        "password_reset_expires_at": "TEXT",
        "password_reset_requested_at": "TEXT",
        "is_active": "INTEGER NOT NULL DEFAULT 1",
    }.items():
        if column_name not in user_columns:
            conn.execute(f"ALTER TABLE users ADD COLUMN {column_name} {column_sql}")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique "
        "ON users(email COLLATE NOCASE) WHERE email IS NOT NULL"
    )
    audit_columns = [row[1] for row in conn.execute("PRAGMA table_info(audit_logs)").fetchall()]
    if "legacy_activity_id" not in audit_columns:
        conn.execute("ALTER TABLE audit_logs ADD COLUMN legacy_activity_id INTEGER")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS audit_logs_legacy_activity_id_unique "
        "ON audit_logs(legacy_activity_id)"
    )
    seed_rbac(conn)
    conn.executescript("""
    CREATE TRIGGER IF NOT EXISTS users_set_role_id_insert
    AFTER INSERT ON users
    BEGIN
      UPDATE users SET role_id=(SELECT id FROM roles WHERE name=NEW.role) WHERE id=NEW.id;
    END;
    CREATE TRIGGER IF NOT EXISTS users_set_role_id_update
    AFTER UPDATE OF role ON users
    BEGIN
      UPDATE users SET role_id=(SELECT id FROM roles WHERE name=NEW.role) WHERE id=NEW.id;
    END;
    CREATE TRIGGER IF NOT EXISTS users_set_role_name_update
    AFTER UPDATE OF role_id ON users
    WHEN NEW.role_id IS NOT NULL
    BEGIN
      UPDATE users SET role=(SELECT name FROM roles WHERE id=NEW.role_id) WHERE id=NEW.id;
    END;
    """)
    conn.execute(
        """UPDATE users SET role_id=(SELECT id FROM roles WHERE name=users.role)
           WHERE role_id IS NULL OR role_id != (SELECT id FROM roles WHERE name=users.role)"""
    )
    conn.execute(
        """INSERT OR IGNORE INTO audit_logs
           (user_id, actor_username, action, resource, created_at, legacy_activity_id)
           SELECT COALESCE((SELECT id FROM users WHERE username=activity_logs.username), 0),
                  activity_logs.username, activity_logs.action, 'legacy',
                  activity_logs.created_at, activity_logs.id
           FROM activity_logs"""
    )
    if not conn.execute("SELECT id FROM users LIMIT 1").fetchone():
        conn.execute("INSERT INTO users(username,password_hash,full_name,role,role_id) VALUES(?,?,?,?,?)",
                     ("admin", generate_password_hash("ChangeMe123!"), "Demo Safety Administrator", "Administrator",
                      conn.execute("SELECT id FROM roles WHERE role_key='admin'").fetchone()["id"]))
    if not conn.execute("SELECT id FROM extinguishers LIMIT 1").fetchone():
        today = date.today()
        sample = [
            ("RCBC-FE-001","RCBC Demo Branch","Ground Floor","Lobby near entrance","ABC Dry Chemical",today.isoformat(),(today+timedelta(days=30)).isoformat(),"Normal",6.5,MINIMUM_WEIGHT_KG,"BR-001","Demo record"),
            ("RCBC-FE-002","RCBC Demo Branch","Ground Floor","Teller area exit","CO2",(today-timedelta(days=35)).isoformat(),(today-timedelta(days=5)).isoformat(),"Needs Inspection",4.0,MINIMUM_WEIGHT_KG,"BR-002","Demo record"),
            ("RCBC-FE-003","RCBC Demo Branch","Second Floor","Records room corridor","ABC Dry Chemical",today.isoformat(),(today+timedelta(days=30)).isoformat(),"Undercharged",3.2,MINIMUM_WEIGHT_KG,"BR-003","Demo record"),
            ("RCBC-FE-004","RCBC Demo Branch","Second Floor","Electrical room entrance","CO2",today.isoformat(),(today+timedelta(days=30)).isoformat(),"Removed",0,MINIMUM_WEIGHT_KG,"BR-004","Demo record"),
        ]
        for row in sample:
            conn.execute("""INSERT INTO extinguishers(unit_code,building,floor,location,extinguisher_type,last_inspection,next_inspection,status,weight_kg,min_weight_kg,bracket_id,notes,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (*row, datetime.now().isoformat(timespec="minutes")))
    conn.execute(
        "UPDATE extinguishers SET min_weight_kg = ?",
        (MINIMUM_WEIGHT_KG,),
    )
    conn.execute("PRAGMA table_info(inspections)")
    columns = [row[1] for row in conn.execute("PRAGMA table_info(inspections)").fetchall()]
    if "measured_weight" not in columns:
        conn.execute("ALTER TABLE inspections ADD COLUMN measured_weight REAL")
    conn.execute("PRAGMA table_info(alerts)")
    alert_columns = [row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()]
    for column_name, column_sql in {
        "state": "TEXT NOT NULL DEFAULT 'Open'",
        "acknowledged_by": "TEXT",
        "acknowledged_at": "TEXT",
        "resolved_at": "TEXT",
    }.items():
        if column_name not in alert_columns:
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {column_name} {column_sql}")
    conn.commit()
    conn.close()


def seed_rbac(conn):
    role_rows = (
        ("admin", "Administrator"),
        ("safety_officer", "Safety Officer"),
        ("audit", "Auditor"),
        ("field_reporter", "Field Reporter"),
    )
    conn.executemany(
        "INSERT OR IGNORE INTO roles(role_key, name) VALUES(?, ?)", role_rows
    )

    permissions = {
        "users": ("read", "create", "update", "delete"),
        "user_access": ("read", "export"),
        "system_settings": ("read", "update", "export"),
        "incidents": ("read", "create", "update", "delete", "archive", "read_own", "export"),
        "checklists": (
            "read", "create", "update", "delete", "complete", "read_own",
            "read_assigned", "complete_assigned", "export",
        ),
        "capa": ("read", "create", "update", "delete", "export"),
        "safety_analytics": ("read", "export"),
        "system_audit_logs": ("read", "export"),
        "audit_logs": ("read", "export"),
        "extinguishers": ("read", "create", "update", "delete"),
        "inspections": ("read", "create", "update", "delete"),
        "alerts": ("read", "update"),
        "reports": ("read", "export"),
    }
    permission_codes = [
        f"{resource}:{action}"
        for resource, actions in permissions.items()
        for action in actions
    ]
    conn.executemany(
        "INSERT OR IGNORE INTO permissions(code) VALUES(?)",
        [(code,) for code in permission_codes],
    )

    grants = {
        "admin": (
            "users:read", "users:create", "users:update", "users:delete",
            "user_access:read", "system_settings:read", "system_settings:update",
            "incidents:read", "incidents:archive", "checklists:read", "capa:read",
            "safety_analytics:read", "system_audit_logs:read", "audit_logs:read",
            "extinguishers:read", "inspections:read", "alerts:read", "reports:read",
        ),
        "safety_officer": (
            "incidents:read", "incidents:create", "incidents:update", "incidents:delete",
            "checklists:read", "checklists:create", "checklists:update", "checklists:delete",
            "capa:read", "capa:create", "capa:update", "capa:delete",
            "safety_analytics:read", "safety_analytics:export",
            "extinguishers:read", "extinguishers:create", "extinguishers:update",
            "extinguishers:delete", "inspections:read", "inspections:create",
            "inspections:update", "inspections:delete", "alerts:read", "alerts:update",
            "reports:read", "reports:export",
        ),
        "audit": (
            "users:read", "user_access:read", "user_access:export",
            "system_settings:read", "system_settings:export",
            "incidents:read", "incidents:export",
            "checklists:read", "checklists:export", "capa:read", "capa:export",
            "safety_analytics:read", "safety_analytics:export",
            "system_audit_logs:read", "system_audit_logs:export",
            "audit_logs:read", "audit_logs:export",
            "extinguishers:read", "inspections:read", "alerts:read",
            "reports:read", "reports:export",
        ),
        "field_reporter": (
            "incidents:create", "incidents:read_own",
            "checklists:read_assigned", "checklists:complete_assigned",
            "checklists:read_own",
        ),
    }
    # Rebuild grants from this policy so stale grants cannot survive an app upgrade.
    conn.execute("DELETE FROM role_permissions")
    for role_key, codes in grants.items():
        role_id = conn.execute(
            "SELECT id FROM roles WHERE role_key=?", (role_key,)
        ).fetchone()["id"]
        conn.executemany(
            """INSERT OR IGNORE INTO role_permissions(role_id, permission_id)
               SELECT ?, id FROM permissions WHERE code=?""",
            [(role_id, code) for code in codes],
        )


def csv_safe(value):
    if isinstance(value, str) and value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def current_user_record():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return db().execute(
        "SELECT * FROM users WHERE id=? AND is_active=1", (user_id,)
    ).fetchone()


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user_record()
        if not user:
            session.clear()
            return redirect(url_for("login"))
        session["username"] = user["username"]
        session["full_name"] = user["full_name"]
        session["role"] = user["role"]
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user_record()
        if not user or user["role"] != "Administrator":
            abort(403)
        session["username"] = user["username"]
        session["full_name"] = user["full_name"]
        session["role"] = user["role"]
        return fn(*args, **kwargs)
    return wrapper


def has_permission(user_id, permission):
    return db().execute(
        """SELECT 1 FROM users u
           JOIN role_permissions rp ON rp.role_id=u.role_id
           JOIN permissions p ON p.id=rp.permission_id
           WHERE u.id=? AND u.is_active=1 AND p.code=?""",
        (user_id, permission),
    ).fetchone() is not None


def enforce_permission(permission):
    user = current_user_record()
    if not user:
        abort(403, "Forbidden: authentication is required.")
    if not has_permission(user["id"], permission):
        abort(403, f"Forbidden: missing permission '{permission}'.")


def require_permission(permission):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            enforce_permission(permission)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


@app.after_request
def audit_request(response):
    if response.status_code >= 400:
        return response
    endpoint = request.endpoint or "unknown"
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not getattr(g, "audit_state_changed", False):
            return response
        action_by_method = {"POST": "create", "PUT": "update", "PATCH": "update", "DELETE": "delete"}
        action = action_by_method[request.method]
        if endpoint in ("edit_user", "edit_extinguisher", "edit_inspection",
                        "acknowledge_alert", "acknowledge_all_alerts"):
            action = "update"
        elif endpoint == "logout":
            action = "logout"
        elif endpoint == "login":
            action = "login"
        elif endpoint == "delete_user":
            action = "delete"
        elif endpoint == "reset_password":
            action = "password_reset"
        if endpoint == "edit_user" and getattr(g, "audit_previous_values", {}).get("role") != request.form.get("role"):
            action = "role_change"
            resource = "user_access"
        elif endpoint == "reset_password":
            resource = "user_access"
        else:
            resource = endpoint
    elif endpoint == "export_reports":
        action, resource = "export", "safety_analytics"
    elif endpoint == "export_audit_logs":
        action, resource = "export", "system_audit_logs"
    elif endpoint == "export_user_access":
        action, resource = "export", "user_access"
    elif getattr(g, "audit_state_changed", False):
        action, resource = "create", "alerts"
    else:
        return response

    user = current_user_record()
    actor = user or getattr(g, "audit_actor", None)
    if actor:
        new_values = getattr(g, "audit_new_values", None) or {
            key: value for key, value in request.form.items()
            if key.lower() not in (
                "_csrf", "password", "new_password", "confirm_password", "current_password"
            )
        }
        before_after = {
            "previous": getattr(g, "audit_previous_values", None),
            "new": new_values or None,
        }
        db().execute(
            """INSERT INTO audit_logs
               (user_id, actor_username, action, resource, created_at, previous_vs_new_values)
               VALUES(?,?,?,?,?,?)""",
            (
                actor["id"], actor["username"], action, resource,
                datetime.now().isoformat(timespec="seconds"),
                json.dumps(before_after, sort_keys=True),
            ),
        )
        db().commit()
    return response

@app.before_request
def csrf_guard():
    if request.method == "POST" and request.endpoint not in ("login", "sensor_heartbeat", "sensor_report"):
        token = session.get("_csrf")
        supplied = request.form.get("_csrf")
        if not token or not supplied or not secrets.compare_digest(token, supplied):
            abort(400, "Invalid or missing security token. Refresh and try again.")

@app.context_processor
def inject_globals():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)

    user = current_user_record()
    if user:
        session["username"] = user["username"]
        session["full_name"] = user["full_name"]
        session["role"] = user["role"]

    email_status = None
    if user:
        email_status = "verified" if user["email_verified"] else ("pending" if user["email"] else "missing")

    return {
        "csrf_token": session["_csrf"],
        "current_user": session.get("full_name"),
        "current_role": session.get("role"),
        "current_email_status": email_status,
    }

@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        user = db().execute(
            "SELECT * FROM users WHERE username=? AND is_active=1", (username,)
        ).fetchone()
        if not user:
            user = db().execute(
                """SELECT * FROM users
                   WHERE email=? COLLATE NOCASE AND is_active=1""",
                (username,),
            ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            if user["email"] and not user["email_verified"]:
                flash("This account's email address has not been verified. Contact an administrator.", "error")
                return render_template("login.html")
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            session["_csrf"] = secrets.token_urlsafe(24)
            g.audit_state_changed = True
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        user = None
        if is_valid_email(email):
            user = db().execute(
                """SELECT id, username, password_reset_requested_at FROM users
                   WHERE email=? COLLATE NOCASE AND email_verified=1 AND is_active=1""",
                (email,),
            ).fetchone()

        if user:
            now = datetime.now(timezone.utc)
            last_requested = user["password_reset_requested_at"]
            cooldown_active = (
                last_requested is not None
                and parse_utc(last_requested) > now - timedelta(minutes=1)
            )
            if not cooldown_active:
                token = secrets.token_urlsafe(32)
                expires_at = now + timedelta(hours=1)
                conn = db()
                conn.execute(
                    """UPDATE users
                       SET password_reset_token_hash=?, password_reset_expires_at=?,
                           password_reset_requested_at=?
                       WHERE id=?""",
                    (
                        hashlib.sha256(token.encode("utf-8")).hexdigest(),
                        expires_at.isoformat(timespec="seconds"),
                        now.isoformat(timespec="seconds"),
                        user["id"],
                    ),
                )
                conn.commit()
                reset_url = url_for("reset_password", token=token, _external=True)
                try:
                    send_email(
                        email,
                        "Reset your FireWatch password",
                        "A password reset was requested for your FireWatch account. "
                        f"Use this link within one hour: {reset_url}\n"
                        "If you did not request this, you can ignore this message.",
                    )
                except (EmailConfigurationError, OSError, ValueError, RuntimeError, smtplib.SMTPException):
                    app.logger.exception("Could not deliver a FireWatch password reset email.")

        flash(
            "If an active account has that verified email address, a password reset link will be sent.",
            "success",
        )
        return redirect(url_for("forgot_password"))

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = db()
    user = conn.execute(
        """SELECT id, username, password_reset_expires_at FROM users
           WHERE password_reset_token_hash=? AND is_active=1""",
        (token_hash,),
    ).fetchone()
    if not user:
        flash("This password reset link is invalid or expired. Request a new one.", "error")
        return redirect(url_for("forgot_password"))

    expires_at = parse_utc(user["password_reset_expires_at"])
    if expires_at <= datetime.now(timezone.utc):
        conn.execute(
            """UPDATE users
               SET password_reset_token_hash=NULL, password_reset_expires_at=NULL,
                   password_reset_requested_at=NULL
               WHERE id=? AND password_reset_token_hash=?
                 AND password_reset_expires_at=?""",
            (user["id"], token_hash, user["password_reset_expires_at"]),
        )
        conn.commit()
        flash("This password reset link is invalid or expired. Request a new one.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")
        if len(password) < 10:
            flash("Password must be at least 10 characters.", "error")
            return render_template("reset_password.html", token=token)
        if password != confirm_password:
            flash("The passwords do not match.", "error")
            return render_template("reset_password.html", token=token)

        g.audit_previous_values = {"password": "reset link"}
        g.audit_actor = {"id": user["id"], "username": user["username"]}
        cursor = conn.execute(
            """UPDATE users
               SET password_hash=?, password_reset_token_hash=NULL,
                   password_reset_expires_at=NULL, password_reset_requested_at=NULL
               WHERE id=? AND password_reset_token_hash=?
                 AND password_reset_expires_at=? AND is_active=1""",
            (
                generate_password_hash(password),
                user["id"],
                token_hash,
                user["password_reset_expires_at"],
            ),
        )
        if cursor.rowcount != 1:
            conn.rollback()
            flash("This password reset link is invalid or expired. Request a new one.", "error")
            return redirect(url_for("forgot_password"))
        conn.commit()
        g.audit_state_changed = True
        g.audit_new_values = {"user_id": user["id"]}
        flash("Password reset. Sign in with your new password.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html", token=token)


@app.route("/verify-email/<token>", methods=["GET", "POST"])
def verify_email(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    user = db().execute(
        """SELECT id, email_verification_expires_at FROM users
           WHERE email_verification_token_hash=?""",
        (token_hash,),
    ).fetchone()
    if not user:
        flash("This verification link is invalid or has already been used.", "error")
        return redirect(url_for("login"))

    expires_at = parse_utc(user["email_verification_expires_at"])
    if expires_at < datetime.now(timezone.utc):
        db().execute(
            """UPDATE users SET email_verification_token_hash=NULL,
               email_verification_expires_at=NULL WHERE id=?""",
            (user["id"],),
        )
        db().commit()
        flash("This verification link has expired. Ask an administrator to send a new one.", "error")
        return redirect(url_for("login"))

    if request.method == "POST":
        db().execute(
            """UPDATE users SET email_verified=1, email_verification_token_hash=NULL,
               email_verification_expires_at=NULL WHERE id=?""",
            (user["id"],),
        )
        db().commit()
        return render_template("email_verified.html")

    return render_template("verify_email.html", token=token)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    g.audit_actor = dict(current_user_record())
    g.audit_state_changed = True
    session.clear()
    return redirect(url_for("login"))

@app.route("/api/sensors/heartbeat", methods=["POST"])
def sensor_heartbeat():
    configured_key = os.environ.get("SENSOR_API_KEY", "").strip()
    if not configured_key:
        return {"error": "Sensor integration is not configured."}, 503

    supplied_key = request.headers.get("X-Sensor-Key", "").strip()
    authorization = request.headers.get("Authorization", "")
    if authorization.startswith("Bearer "):
        supplied_key = authorization.removeprefix("Bearer ").strip()
    if not supplied_key or not secrets.compare_digest(supplied_key, configured_key):
        return {"error": "Unauthorized."}, 401

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = request.form.to_dict()
    sensor_id = str(payload.get("sensor_id") or payload.get("bracket_id") or "default").strip()
    if not sensor_id:
        sensor_id = "default"
    sensor_heartbeats[sensor_id] = datetime.now(timezone.utc)
    return {
        "status": "ok",
        "sensor_id": sensor_id,
        "received_at": sensor_heartbeats[sensor_id].isoformat(),
    }

@app.route("/api/report", methods=["POST"])
def sensor_report():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return {"error": "Request body must be a JSON object."}, 400

    bracket = payload.get("bracket")
    if bracket is None:
        bracket = payload.get("bracket_id")
    bracket = str(bracket).strip() if bracket is not None else ""
    if not bracket:
        return {"error": "bracket is required."}, 400

    location = str(payload.get("location", "")).strip()
    tag = str(payload.get("tag", "none")).strip() or "none"
    if "weight" not in payload or "tilt" not in payload or "removed" not in payload:
        return {"error": "weight, tilt, and removed are required."}, 400
    try:
        weight = float(payload["weight"])
        tilt = float(payload["tilt"])
    except (TypeError, ValueError):
        return {"error": "weight and tilt must be numbers."}, 400
    if isinstance(payload["removed"], bool):
        removed = payload["removed"]
    else:
        return {"error": "removed must be a boolean."}, 400

    status = payload.get("status")
    status_map = {"Inspection due": "Needs Inspection"}
    status = status_map.get(status, status)
    if status not in STATUSES:
        return {"error": "status is invalid.", "accepted_statuses": STATUSES}, 400

    days = payload.get("daysSinceInspection", 0)
    if isinstance(days, bool) or not isinstance(days, int) or days < 0:
        return {"error": "daysSinceInspection must be a non-negative integer."}, 400

    reported_time = payload.get("time", 0)
    if isinstance(reported_time, bool) or not isinstance(reported_time, (int, float)):
        return {"error": "time must be Unix seconds or 0."}, 400
    reported_time = int(reported_time)
    if reported_time >= 100000000000:
        reported_time = reported_time // 1000

    now = datetime.now(timezone.utc)
    if reported_time:
        try:
            reported_at = datetime.fromtimestamp(reported_time, timezone.utc)
        except (OverflowError, OSError, ValueError):
            reported_at = now
    else:
        reported_at = now

    conn = db()
    unit = conn.execute(
        "SELECT id FROM extinguishers WHERE bracket_id=?",
        (bracket,),
    ).fetchone()
    updated_at = now.isoformat(timespec="seconds")
    try:
        if unit:
            conn.execute(
                """UPDATE extinguishers
                   SET location=?, status=?, weight_kg=?, updated_at=?
                   WHERE id=?""",
                (location or "", status, weight, updated_at, unit["id"]),
            )
        else:
            conn.execute(
                """INSERT INTO extinguishers
                   (unit_code,building,floor,location,extinguisher_type,last_inspection,
                    next_inspection,status,weight_kg,min_weight_kg,bracket_id,notes,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    bracket, "Sensor reported", "", location,
                    "ABC Dry Chemical", None, None, status, weight,
                    MINIMUM_WEIGHT_KG, bracket,
                    f"Created by sensor report; tag={tag}; tilt={tilt:.1f}; "
                    f"removed={str(removed).lower()}; days_since_inspection={days}; "
                    f"reported_time={reported_at.isoformat()}",
                    updated_at,
                ),
            )
        conn.commit()
    except DB_INTEGRITY_ERRORS:
        conn.rollback()
        existing = conn.execute(
            "SELECT id FROM extinguishers WHERE unit_code=? OR bracket_id=?",
            (bracket, bracket),
        ).fetchone()
        if not existing:
            return {"error": "Unable to persist sensor report."}, 500
        conn.execute(
            "UPDATE extinguishers SET location=?,status=?,weight_kg=?,updated_at=? WHERE id=?",
            (location or "", status, weight, updated_at, existing["id"]),
        )
        conn.commit()

    sensor_heartbeats[bracket] = now
    return {
        "status": "ok",
        "bracket": bracket,
        "normalized_status": status,
        "received_at": now.isoformat(timespec="seconds"),
        "reported_at": reported_at.isoformat(timespec="seconds"),
        "tag": tag,
    }, 200

@app.route("/dashboard")
@login_required
@require_permission("extinguishers:read")
def dashboard():
    conn = db()
    units = conn.execute("SELECT * FROM extinguishers ORDER BY unit_code").fetchall()
    created_alert_ids = ensure_status_alerts(conn)
    if created_alert_ids:
        conn.commit()
        send_alert_notifications(conn, created_alert_ids)
        g.audit_state_changed = True
        g.audit_new_values = {"source": "status_reconciliation"}
    open_alert_count = sum(
        1
        for alert in conn.execute("SELECT state, acknowledged, acknowledged_by FROM alerts")
        if alert_state_from_row(alert) == "Open"
    )
    status_colors = {
        "Normal": "#22b47e",
        "Needs Inspection": "#f4b956",
        "Undercharged": "#f0a351",
        "Removed": "#f15a4a",
        "Tampered": "#c94c8a",
        "Offline": "#8795a7",
    }
    counts = {status: 0 for status in STATUSES}
    for unit in units:
        counts[unit["status"]] = counts.get(unit["status"], 0) + 1

    distribution = []
    for status, count in counts.items():
        if count:
            distribution.append((status, count, status_colors.get(status, "#8795a7")))

    if units:
        chart_stops = []
        accumulated = 0
        total_units = len(units)
        for status, count, color in distribution:
            start = accumulated / total_units * 100
            accumulated += count
            end = accumulated / total_units * 100
            chart_stops.append(f"{color} {start:.3f}% {end:.3f}%")
        chart_background = f"conic-gradient({', '.join(chart_stops)})"
    else:
        chart_background = "conic-gradient(#e7ebf0 0% 100%)"

    inspections = conn.execute("""SELECT i.*, e.unit_code FROM inspections i JOIN extinguishers e ON e.id=i.extinguisher_id
                                  ORDER BY i.inspection_date DESC, i.id DESC LIMIT 5""").fetchall()
    sensor_configured = bool(os.environ.get("SENSOR_API_KEY", "").strip())
    latest_heartbeat = max(sensor_heartbeats.values(), default=None)
    sensor_connected = bool(
        sensor_configured
        and latest_heartbeat
        and (datetime.now(timezone.utc) - latest_heartbeat).total_seconds()
        <= SENSOR_HEARTBEAT_TIMEOUT_SECONDS
    )
    if not sensor_configured:
        sensor_status = "Unavailable"
        sensor_status_detail = "Integration not configured"
    elif sensor_connected:
        sensor_status = "Connected"
        sensor_status_detail = "Web heartbeat received"
    else:
        sensor_status = "Not connected"
        sensor_status_detail = "No recent heartbeat"
    return render_template(
        "dashboard.html",
        units=units,
        counts=counts,
        open_alert_count=open_alert_count,
        distribution=distribution,
        chart_background=chart_background,
        inspections=inspections,
        sensor_status=sensor_status,
        sensor_status_detail=sensor_status_detail,
    )

@app.route("/extinguishers")
@login_required
@require_permission("extinguishers:read")
def extinguishers():
    q = request.args.get("q","").strip()
    status = request.args.get("status","")
    sql = "SELECT * FROM extinguishers WHERE 1=1"
    args = []
    if q:
        sql += " AND (unit_code LIKE ? OR location LIKE ? OR floor LIKE ?)"
        args += [f"%{q}%"]*3
    if status in STATUSES:
        sql += " AND status=?"; args.append(status)
    sql += " ORDER BY unit_code"
    return render_template("extinguishers.html", units=db().execute(sql,args).fetchall(), q=q, selected_status=status, statuses=STATUSES, today_date=date.today().isoformat())

@app.route("/extinguishers/new", methods=["GET","POST"])
@login_required
@require_permission("extinguishers:create")
def new_extinguisher():
    if request.method == "POST":
        form = request.form
        try:
            last_inspection = form.get("last_inspection") or None
            bracket_id = form.get("bracket_id", "").strip()
            derived = derive_extinguisher_fields(
                form["extinguisher_type"],
                last_inspection,
                bracket_id,
                None,
            )
            db().execute("""INSERT INTO extinguishers(unit_code,building,floor,location,extinguisher_type,last_inspection,next_inspection,status,weight_kg,min_weight_kg,bracket_id,notes,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
                form["unit_code"].strip(), form["building"].strip(), form["floor"].strip(), form["location"].strip(),
                form["extinguisher_type"], last_inspection, derived["next_inspection"],
                derived["status"], None, derived["minimum_weight"],
                bracket_id, form.get("notes","").strip(), datetime.now().isoformat(timespec="minutes")))
            db().commit()
            g.audit_state_changed = True
            flash("Extinguisher registered.", "success")
            return redirect(url_for("extinguishers"))
        except DB_INTEGRITY_ERRORS + (ValueError, KeyError):
            db().rollback()
            flash("Could not save. Check required fields and that the unit code is unique.", "error")
    return render_template("extinguisher_form.html", unit=None, statuses=STATUSES)

@app.route("/extinguishers/<int:unit_id>/edit", methods=["GET","POST"])
@login_required
@require_permission("extinguishers:update")
def edit_extinguisher(unit_id):
    unit = db().execute("SELECT * FROM extinguishers WHERE id=?", (unit_id,)).fetchone()
    if not unit: abort(404)
    if request.method == "POST":
        g.audit_previous_values = dict(unit)
        f = request.form
        try:
            last_inspection = f.get("last_inspection") or None
            bracket_id = f.get("bracket_id", "").strip()
            current_weight = unit["weight_kg"]
            if current_weight is not None:
                current_weight = float(current_weight)
            derived = derive_extinguisher_fields(f["extinguisher_type"], last_inspection, bracket_id, current_weight)
            db().execute("""UPDATE extinguishers SET unit_code=?,building=?,floor=?,location=?,extinguisher_type=?,last_inspection=?,next_inspection=?,status=?,weight_kg=?,min_weight_kg=?,bracket_id=?,notes=?,updated_at=? WHERE id=?""",
            (f["unit_code"].strip(),f["building"].strip(),f["floor"].strip(),f["location"].strip(),f["extinguisher_type"],last_inspection,derived["next_inspection"],derived["status"],derived["current_weight"],derived["minimum_weight"],bracket_id,f.get("notes","").strip(),datetime.now().isoformat(timespec="minutes"),unit_id))
            db().commit()
            g.audit_state_changed = True
            flash("Extinguisher updated.", "success")
            return redirect(url_for("extinguishers"))
        except DB_INTEGRITY_ERRORS + (ValueError, KeyError):
            db().rollback(); flash("Could not save. Check the fields and unique unit code.", "error")
    return render_template("extinguisher_form.html", unit=unit, statuses=STATUSES)

@app.route("/inspections", methods=["GET","POST"])
@login_required
def inspections():
    enforce_permission(
        "inspections:create" if request.method == "POST" else "inspections:read"
    )
    conn = db()
    preselected_unit_id = request.args.get("unit_id")
    result_filter = request.args.get("result", "")
    selected_only = request.args.get("selected_only") == "1"

    if request.method == "POST":
        f = request.form
        unit = conn.execute("SELECT * FROM extinguishers WHERE id=?", (f.get("extinguisher_id"),)).fetchone()
        if not unit: abort(400)

        result = f.get("result", "Normal").strip()
        if result not in INSPECTION_RESULTS:
            flash("Choose a valid inspection result.", "error")
            return redirect(url_for("inspections", unit_id=unit["id"]))

        minimum_weight = unit["min_weight_kg"]
        if minimum_weight is None or minimum_weight <= 0:
            minimum_weight = min_weight_for_type(unit["extinguisher_type"])

        measured_weight_raw = f.get("measured_weight", "").strip()
        try:
            measured_weight = None if measured_weight_raw == "" else float(measured_weight_raw)
            if measured_weight is not None and measured_weight < 0:
                raise ValueError
            inspection_day = date.fromisoformat(f.get("inspection_date") or date.today().isoformat())
        except ValueError:
            flash("Enter a valid inspection date and non-negative measured weight.", "error")
            return redirect(url_for("inspections", unit_id=unit["id"]))
        inspection_date = inspection_day.isoformat()
        notes = f.get("notes", "").strip()

        if result == "Removed":
            measured_weight = None
        elif measured_weight is not None and measured_weight < minimum_weight:
            result = "Undercharged"

        if result != "Normal" and not notes:
            flash("Notes are required for non-normal inspection findings.", "error")
            return redirect(url_for("inspections", unit_id=unit["id"]))

        if result == "Removed":
            status = "Removed"
        elif result == "Undercharged" or (
            measured_weight is not None
            and measured_weight < minimum_weight
        ):
            status = "Undercharged"
        elif result == "Damaged / Needs Servicing":
            status = "Needs Inspection"
        else:
            status = "Normal"

        conn.execute("INSERT INTO inspections(extinguisher_id,inspector,inspection_date,result,measured_weight,notes) VALUES(?,?,?,?,?,?)",
                     (unit["id"], session.get("full_name", "Inspector"), inspection_date, result, measured_weight, notes))
        next_date = (inspection_day + timedelta(days=30)).isoformat()
        conn.execute("UPDATE extinguishers SET weight_kg=?,last_inspection=?,next_inspection=?,status=?,updated_at=? WHERE id=?",
                     (None if measured_weight is None else measured_weight, inspection_date, next_date, status, datetime.now().isoformat(timespec="minutes"), unit["id"]))
        new_alert_ids = []
        if result != "Normal":
            cursor = conn.execute("INSERT INTO alerts(extinguisher_id,alert_type,message,created_at,state) VALUES(?,?,?,?,?)",
                         (unit["id"], result, f"Inspection recorded: {result}. {notes}", datetime.now().isoformat(timespec="minutes"), "Open"))
            new_alert_ids.append(cursor.lastrowid)

        active_alerts = conn.execute("SELECT * FROM alerts WHERE extinguisher_id=? AND state IN ('Open','Acknowledged')", (unit["id"],)).fetchall()
        if result == "Normal":
            for alert in active_alerts:
                conn.execute("UPDATE alerts SET state='Resolved', resolved_at=?, acknowledged=1 WHERE id=?",
                             (datetime.now().isoformat(timespec="minutes"), alert["id"]))

        conn.commit()
        send_alert_notifications(conn, new_alert_ids)
        g.audit_state_changed = True
        flash("Inspection record saved.", "success")
        return redirect(url_for("inspections", unit_id=unit["id"], selected_only=1))

    rows = conn.execute("""SELECT i.*, e.unit_code, e.location, e.floor, e.extinguisher_type, e.status AS extinguisher_status
                           FROM inspections i JOIN extinguishers e ON e.id=i.extinguisher_id
                           ORDER BY i.inspection_date DESC, i.id DESC""").fetchall()
    if result_filter:
        rows = [row for row in rows if row["result"] == result_filter]
    if selected_only and preselected_unit_id:
        rows = [row for row in rows if str(row["extinguisher_id"]) == str(preselected_unit_id)]

    units = conn.execute("SELECT id,unit_code,location,extinguisher_type,floor,status,weight_kg,min_weight_kg FROM extinguishers ORDER BY unit_code").fetchall()
    unit_lookup = {str(u["id"]): u for u in units}
    selected_unit = unit_lookup.get(str(preselected_unit_id), None)
    return render_template(
        "inspections.html",
        inspections=rows,
        units=units,
        statuses=INSPECTION_RESULTS,
        selected_unit_id=preselected_unit_id,
        selected_unit=selected_unit,
        result_filter=result_filter,
        selected_only=selected_only,
        today=date.today().isoformat(),
    )

@app.route("/inspections/<int:inspection_id>/edit", methods=["GET", "POST"])
@login_required
@require_permission("inspections:update")
def edit_inspection(inspection_id):
    conn = db()
    inspection = conn.execute(
        """SELECT i.*, e.unit_code, e.location, e.extinguisher_type,
                  e.bracket_id, e.min_weight_kg
           FROM inspections i
           JOIN extinguishers e ON e.id=i.extinguisher_id
           WHERE i.id=?""",
        (inspection_id,),
    ).fetchone()
    if not inspection:
        abort(404)

    minimum_weight = inspection["min_weight_kg"]
    if minimum_weight is None or minimum_weight <= 0:
        minimum_weight = min_weight_for_type(inspection["extinguisher_type"])

    if request.method == "POST":
        g.audit_previous_values = dict(inspection)
        form = request.form
        result = form.get("result", "").strip()
        if result not in INSPECTION_RESULTS:
            flash("Choose a valid inspection result.", "error")
            return redirect(url_for("edit_inspection", inspection_id=inspection_id))

        measured_weight_raw = form.get("measured_weight", "").strip()
        try:
            measured_weight = None if measured_weight_raw == "" else float(measured_weight_raw)
            if measured_weight is not None and measured_weight < 0:
                raise ValueError
            inspection_day = date.fromisoformat(form.get("inspection_date", ""))
        except ValueError:
            flash("Enter a valid inspection date and non-negative measured weight.", "error")
            return redirect(url_for("edit_inspection", inspection_id=inspection_id))

        notes = form.get("notes", "").strip()
        if result == "Removed":
            measured_weight = None
        elif measured_weight is not None and measured_weight < minimum_weight:
            result = "Undercharged"

        if result != "Normal" and not notes:
            flash("Notes are required for non-normal inspection findings.", "error")
            return redirect(url_for("edit_inspection", inspection_id=inspection_id))

        latest_before = conn.execute(
            """SELECT id FROM inspections
               WHERE extinguisher_id=?
               ORDER BY inspection_date DESC, id DESC LIMIT 1""",
            (inspection["extinguisher_id"],),
        ).fetchone()
        conn.execute(
            """UPDATE inspections
               SET inspection_date=?, result=?, measured_weight=?, notes=?
               WHERE id=?""",
            (
                inspection_day.isoformat(),
                result,
                measured_weight,
                notes,
                inspection_id,
            ),
        )
        latest = conn.execute(
            """SELECT * FROM inspections
               WHERE extinguisher_id=?
               ORDER BY inspection_date DESC, id DESC LIMIT 1""",
            (inspection["extinguisher_id"],),
        ).fetchone()

        affects_current_status = (
            latest_before["id"] == inspection_id or latest["id"] == inspection_id
        )
        if not inspection["bracket_id"] or latest["result"] == "Removed":
            status = "Removed"
        elif latest["result"] == "Undercharged":
            status = "Undercharged"
        elif latest["result"] == "Damaged / Needs Servicing":
            status = "Needs Inspection"
        else:
            status = derive_extinguisher_fields(
                inspection["extinguisher_type"],
                latest["inspection_date"],
                inspection["bracket_id"],
                latest["measured_weight"],
            )["status"]

        next_inspection = (
            date.fromisoformat(latest["inspection_date"]) + timedelta(days=30)
        ).isoformat()
        conn.execute(
            """UPDATE extinguishers
               SET weight_kg=?, last_inspection=?, next_inspection=?, status=?, updated_at=?
               WHERE id=?""",
            (
                latest["measured_weight"],
                latest["inspection_date"],
                next_inspection,
                status,
                datetime.now().isoformat(timespec="minutes"),
                inspection["extinguisher_id"],
            ),
        )
        if affects_current_status:
            conn.execute(
                """UPDATE alerts
                   SET state='Resolved', resolved_at=?, acknowledged=1
                   WHERE extinguisher_id=? AND state IN ('Open', 'Acknowledged')""",
                (
                    datetime.now().isoformat(timespec="minutes"),
                    inspection["extinguisher_id"],
                ),
            )
            new_alert_ids = []
            if latest["result"] != "Normal":
                cursor = conn.execute(
                    """INSERT INTO alerts
                       (extinguisher_id, alert_type, message, created_at, state)
                       VALUES(?, ?, ?, ?, 'Open')""",
                    (
                        inspection["extinguisher_id"],
                        latest["result"],
                        f"Inspection recorded: {latest['result']}. {latest['notes']}",
                        datetime.now().isoformat(timespec="minutes"),
                    ),
                )
                new_alert_ids.append(cursor.lastrowid)
            new_alert_ids.extend(ensure_status_alerts(conn))
        else:
            new_alert_ids = []

        conn.commit()
        send_alert_notifications(conn, new_alert_ids)
        g.audit_state_changed = True
        flash("Inspection record updated.", "success")
        return redirect(
            url_for(
                "inspections",
                unit_id=inspection["extinguisher_id"],
                selected_only=1,
            )
        )

    return render_template(
        "inspection_edit.html",
        inspection=inspection,
        minimum_weight=minimum_weight,
        results=INSPECTION_RESULTS,
    )

@app.route("/alerts")
@login_required
@require_permission("alerts:read")
def alerts():
    conn = db()
    active_filter = request.args.get("state", "All")
    created_alert_ids = ensure_status_alerts(conn)
    units = conn.execute("SELECT * FROM extinguishers WHERE next_inspection IS NOT NULL AND next_inspection < ? ORDER BY next_inspection ASC", (date.today().isoformat(),)).fetchall()
    for unit in units:
        existing = conn.execute("SELECT id FROM alerts WHERE extinguisher_id=? AND state IN ('Open','Acknowledged') AND alert_type='Inspection overdue' LIMIT 1", (unit["id"],)).fetchone()
        if not existing:
            cursor = conn.execute("INSERT INTO alerts(extinguisher_id,alert_type,message,created_at,state) VALUES(?,?,?,?,?)",
                         (unit["id"], "Inspection overdue", f"Inspection overdue since {unit['next_inspection']}", datetime.now().isoformat(timespec="minutes"), "Open"))
            created_alert_ids.append(cursor.lastrowid)
    conn.commit()
    send_alert_notifications(conn, created_alert_ids)
    if created_alert_ids:
        g.audit_state_changed = True
        g.audit_new_values = {"source": "alert_reconciliation"}
    rows = conn.execute("""SELECT a.*, e.unit_code, e.location, e.floor, e.extinguisher_type,
                           CASE WHEN a.state IS NOT NULL THEN a.state
                                WHEN a.acknowledged = 1 THEN 'Acknowledged'
                                ELSE 'Open' END AS alert_state,
                           COALESCE(a.acknowledged_by, '') AS acknowledged_by,
                           a.acknowledged_at
                           FROM alerts a JOIN extinguishers e ON e.id=a.extinguisher_id
                           ORDER BY CASE WHEN a.state='Open' THEN 0 WHEN a.state='Acknowledged' THEN 1 ELSE 2 END, a.created_at DESC""").fetchall()
    rows_with_state = [{**dict(row), "alert_state": alert_state_from_row(row)} for row in rows]
    counts = {name: sum(1 for r in rows_with_state if r["alert_state"] == name) for name in ["Open", "Acknowledged", "Resolved"]}
    counts["All"] = len(rows_with_state)
    filtered = []
    for row in rows_with_state:
        if active_filter != "All" and row["alert_state"] != active_filter:
            continue
        filtered.append(row)
    return render_template("alerts.html", alerts=filtered, active_filter=active_filter, counts=counts)

@app.route("/alerts/<int:alert_id>/acknowledge", methods=["POST"])
@login_required
@require_permission("alerts:update")
def acknowledge_alert(alert_id):
    conn = db()
    alert = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not alert: abort(404)
    g.audit_previous_values = dict(alert)
    conn.execute("UPDATE alerts SET acknowledged=1, acknowledged_by=?, acknowledged_at=?, state='Acknowledged' WHERE id=?",
                 (session.get("full_name", session.get("username", "System")), datetime.now().isoformat(timespec="minutes"), alert_id))
    conn.commit()
    g.audit_state_changed = True
    flash("Alert acknowledged.", "success")
    return redirect(url_for("alerts"))

@app.route("/alerts/acknowledge-all", methods=["POST"])
@login_required
@require_permission("alerts:update")
def acknowledge_all_alerts():
    conn = db()
    g.audit_previous_values = [
        dict(row) for row in conn.execute(
            "SELECT id, state, acknowledged, acknowledged_by FROM alerts WHERE state='Open' OR acknowledged=0"
        ).fetchall()
    ]
    conn.execute("UPDATE alerts SET acknowledged=1, acknowledged_by=?, acknowledged_at=?, state='Acknowledged' WHERE state='Open' OR acknowledged=0",
                 (session.get("full_name", session.get("username", "System")), datetime.now().isoformat(timespec="minutes")))
    conn.commit()
    g.audit_state_changed = True
    flash("All open alerts acknowledged.", "success")
    return redirect(url_for("alerts"))

@app.route("/reports")
@login_required
@require_permission("reports:read")
def reports():
    conn = db()
    units = conn.execute("SELECT * FROM extinguishers ORDER BY building,floor,unit_code").fetchall()
    rows = conn.execute("""SELECT e.unit_code,e.building,e.floor,e.location,i.inspection_date,i.inspector,i.result,i.notes
                           FROM inspections i JOIN extinguishers e ON e.id=i.extinguisher_id
                           ORDER BY i.inspection_date DESC""").fetchall()
    return render_template("reports.html", units=units, inspections=rows)

@app.route("/reports/export.csv")
@login_required
@require_permission("safety_analytics:export")
def export_reports():
    rows = db().execute(
        """SELECT e.unit_code,e.building,e.floor,e.location,i.inspection_date,
                  i.inspector,i.result,i.notes
           FROM inspections i JOIN extinguishers e ON e.id=i.extinguisher_id
           ORDER BY i.inspection_date DESC, i.id DESC"""
    ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ("unit_code", "building", "floor", "location", "inspection_date",
         "inspector", "result", "notes")
    )
    writer.writerows(tuple(csv_safe(value) for value in row) for row in rows)
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=safety-reports.csv"
    return response


@app.route("/admin/users/export.csv")
@login_required
@require_permission("user_access:export")
def export_user_access():
    rows = db().execute(
        """SELECT username, full_name, role FROM users
           WHERE is_active=1 ORDER BY username"""
    ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(("username", "full_name", "role"))
    writer.writerows(tuple(csv_safe(value) for value in row) for row in rows)
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=user-access.csv"
    return response


@app.route("/admin/audit-logs/export.csv")
@login_required
@require_permission("system_audit_logs:export")
def export_audit_logs():
    rows = db().execute(
        """SELECT user_id, actor_username, action, resource, created_at,
                  previous_vs_new_values
           FROM audit_logs ORDER BY id"""
    ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ("user_id", "actor_username", "action", "resource", "created_at",
         "previous_vs_new_values")
    )
    writer.writerows(tuple(csv_safe(value) for value in row) for row in rows)
    response = make_response(output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=audit-logs.csv"
    return response


@app.route("/admin/users", methods=["GET","POST"])
@login_required
def users():
    enforce_permission("users:create" if request.method == "POST" else "users:read")
    if request.method == "GET":
        enforce_permission("audit_logs:read")
    conn = db()
    if request.method == "POST":
        f = request.form
        username = f.get("username", "").strip()
        password = f.get("password", "")
        full_name = f.get("full_name", "").strip()
        email = f.get("email", "").strip().lower()
        role = f.get("role", "Safety Officer")
        if not username or len(password) < 10 or not full_name or role not in USER_ROLES or not is_valid_email(email):
            flash("Enter all fields with a valid email address. Password must be at least 10 characters.", "error")
        else:
            try:
                role_id = conn.execute(
                    "SELECT id FROM roles WHERE name=?", (role,)
                ).fetchone()["id"]
                cursor = conn.execute(
                    """INSERT INTO users(username,password_hash,full_name,role,role_id,email)
                       VALUES(?,?,?,?,?,?)""",
                    (username, generate_password_hash(password), full_name, role, role_id, email),
                )
                user_id = cursor.lastrowid
                token = create_email_verification(conn, user_id, email)
                conn.commit()
                g.audit_state_changed = True
                delivery_error = send_verification_email_safely(email, token)
                if not delivery_error:
                    flash("User created. A verification email was sent.", "success")
                else:
                    flash(f"User created, but {delivery_error} Correct the settings and resend the verification email.", "error")
            except DB_INTEGRITY_ERRORS:
                conn.rollback()
                flash("That username or email address is already in use.", "error")
        return redirect(url_for("users"))
    all_users = conn.execute(
        """SELECT id,username,full_name,role,email,email_verified FROM users
           WHERE is_active=1 ORDER BY username"""
    ).fetchall()
    logs = conn.execute(
        "SELECT actor_username AS username, action, created_at FROM audit_logs ORDER BY id DESC LIMIT 20"
    ).fetchall()
    return render_template("users.html", users=all_users, logs=logs)

@app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
@login_required
@require_permission("users:update")
def edit_user(user_id):
    conn = db()
    user = conn.execute(
        "SELECT * FROM users WHERE id=? AND is_active=1", (user_id,)
    ).fetchone()
    if not user:
        abort(404)

    if request.method == "POST":
        g.audit_previous_values = {
            "username": user["username"], "full_name": user["full_name"],
            "role": user["role"], "email": user["email"],
        }
        f = request.form
        username = f.get("username", "").strip()
        full_name = f.get("full_name", "").strip()
        email = f.get("email", "").strip().lower()
        role = f.get("role", "")
        password = f.get("password", "")

        if not username or not full_name or role not in USER_ROLES or (email and not is_valid_email(email)):
            flash("Enter a username and full name, choose a valid role, and enter a valid email address.", "error")
            return redirect(url_for("edit_user", user_id=user_id))
        if password and len(password) < 10:
            flash("Password must be at least 10 characters.", "error")
            return redirect(url_for("edit_user", user_id=user_id))
        if user_id == session.get("user_id") and role != "Administrator":
            flash("You cannot remove your own administrator access.", "error")
            return redirect(url_for("edit_user", user_id=user_id))
        if user["role"] == "Administrator" and role != "Administrator":
            other_admins = conn.execute(
                """SELECT COUNT(*) FROM users
                   WHERE role='Administrator' AND is_active=1 AND id != ?""",
                (user_id,),
            ).fetchone()[0]
            if other_admins == 0:
                flash("The last administrator cannot be demoted.", "error")
                return redirect(url_for("edit_user", user_id=user_id))

        try:
            role_id = conn.execute(
                "SELECT id FROM roles WHERE name=?", (role,)
            ).fetchone()["id"]
            email_changed = email != (user["email"] or "")
            verification_token = None
            if password:
                conn.execute(
                    """UPDATE users SET username=?, full_name=?, role=?, role_id=?,
                       password_hash=?, email=? WHERE id=?""",
                    (username, full_name, role, role_id, generate_password_hash(password), email or None, user_id),
                )
            else:
                conn.execute(
                    """UPDATE users SET username=?, full_name=?, role=?, role_id=?,
                       email=? WHERE id=?""",
                    (username, full_name, role, role_id, email or None, user_id),
                )
            if email_changed:
                if email:
                    verification_token = create_email_verification(conn, user_id, email)
                else:
                    conn.execute(
                        """UPDATE users SET email_verified=0,
                           email_verification_token_hash=NULL,
                           email_verification_expires_at=NULL WHERE id=?""",
                        (user_id,),
                    )
            conn.commit()
            g.audit_state_changed = True
            if verification_token:
                delivery_error = send_verification_email_safely(email, verification_token)
                if not delivery_error:
                    flash("User updated. A verification email was sent.", "success")
                else:
                    flash(f"User updated, but {delivery_error} Correct the settings and resend the verification email.", "error")
            else:
                flash("User updated.", "success")
            return redirect(url_for("users"))
        except DB_INTEGRITY_ERRORS:
            conn.rollback()
            flash("That username or email address is already in use.", "error")
            return redirect(url_for("edit_user", user_id=user_id))

    return render_template("user_form.html", user=user, roles=USER_ROLES)


def send_verification_email_safely(email, token):
    try:
        send_verification_email(email, token)
    except EmailConfigurationError as error:
        app.logger.error("Could not deliver a FireWatch email verification message: %s", error)
        return str(error)
    except (OSError, ValueError, RuntimeError, smtplib.SMTPException):
        app.logger.exception("Could not deliver a FireWatch email verification message.")
        return "SMTP delivery failed. Check the app log and SMTP host, port, TLS mode, and credentials."
    return None


@app.route("/admin/users/<int:user_id>/email-verification", methods=["POST"])
@login_required
@require_permission("users:update")
def resend_email_verification(user_id):
    conn = db()
    user = conn.execute(
        "SELECT id, email, email_verified FROM users WHERE id=? AND is_active=1",
        (user_id,),
    ).fetchone()
    if not user:
        abort(404)
    if not user["email"]:
        flash("Add an email address before sending a verification link.", "error")
        return redirect(url_for("edit_user", user_id=user_id))
    if user["email_verified"]:
        flash("This email address is already verified.", "success")
        return redirect(url_for("edit_user", user_id=user_id))

    token = create_email_verification(conn, user_id, user["email"])
    conn.commit()
    g.audit_state_changed = True
    delivery_error = send_verification_email_safely(user["email"], token)
    if not delivery_error:
        flash("A new verification email was sent.", "success")
    else:
        flash(f"{delivery_error} Correct the settings and try again.", "error")
    return redirect(url_for("edit_user", user_id=user_id))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@login_required
@require_permission("users:delete")
def delete_user(user_id):
    conn = db()
    user = conn.execute(
        "SELECT id, username, role FROM users WHERE id=? AND is_active=1",
        (user_id,),
    ).fetchone()
    if not user:
        abort(404)

    if user_id == session.get("user_id"):
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("users"))

    if user["role"] == "Administrator":
        admin_count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role='Administrator' AND is_active=1"
        ).fetchone()[0]
        if admin_count <= 1:
            flash("The last administrator cannot be deleted.", "error")
            return redirect(url_for("users"))

    g.audit_previous_values = dict(user)
    deleted_username = f"deleted-user-{user_id}"
    suffix = 1
    while conn.execute(
        "SELECT 1 FROM users WHERE username=? AND id!=?",
        (deleted_username, user_id),
    ).fetchone():
        deleted_username = f"deleted-user-{user_id}-{suffix}"
        suffix += 1
    conn.execute(
        """UPDATE users
           SET username=?, full_name='Deleted user', password_hash=?, email=NULL,
               email_verified=0, email_verification_token_hash=NULL,
               email_verification_expires_at=NULL, is_active=0
           WHERE id=?""",
        (deleted_username, generate_password_hash(secrets.token_urlsafe(32)), user_id),
    )
    conn.commit()
    g.audit_state_changed = True
    flash("User deleted.", "success")
    return redirect(url_for("users"))

@app.errorhandler(403)
def forbidden(error):
    return render_template(
        "error.html", code=403,
        message=getattr(error, "description", "Forbidden: insufficient permissions."),
    ), 403
@app.errorhandler(404)
def not_found(_): return render_template("error.html", code=404, message="The requested record or page was not found."), 404
@app.errorhandler(400)
def bad_request(e): return render_template("error.html", code=400, message=getattr(e, "description", "Bad request.")), 400

if not USE_POSTGRES:
    init_db()  # SQLite only; the Supabase schema already exists.
if __name__ == "__main__":
    app.run(debug=True)
