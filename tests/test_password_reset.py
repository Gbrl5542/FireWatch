import hashlib
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import app as firewatch
from werkzeug.security import check_password_hash, generate_password_hash


class PasswordResetTests(unittest.TestCase):
    def setUp(self):
        self.original_db_path = firewatch.DB_PATH
        self.temp_dir = tempfile.TemporaryDirectory()
        firewatch.DB_PATH = os.path.join(self.temp_dir.name, "test.db")
        firewatch.init_db()
        with firewatch.app.app_context():
            conn = firewatch.db()
            conn.execute(
                """INSERT INTO users
                   (username, password_hash, full_name, role, email, email_verified)
                   VALUES(?,?,?,?,?,1)""",
                (
                    "verified-user",
                    generate_password_hash("InitialPassword123"),
                    "Verified User",
                    "Safety Officer",
                    "verified@example.com",
                ),
            )
            conn.execute(
                """INSERT INTO users
                   (username, password_hash, full_name, role, email, email_verified)
                   VALUES(?,?,?,?,?,0)""",
                (
                    "pending-user",
                    generate_password_hash("InitialPassword123"),
                    "Pending User",
                    "Safety Officer",
                    "pending@example.com",
                ),
            )
            conn.commit()
        self.client = firewatch.app.test_client()

    def tearDown(self):
        firewatch.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def csrf_token(self):
        self.client.get("/forgot-password")
        with self.client.session_transaction() as session:
            return session["_csrf"]

    def test_password_reset_link_is_hashed_single_use_and_allows_email_login(self):
        csrf = self.csrf_token()
        with patch.object(firewatch, "send_email") as send_email:
            response = self.client.post(
                "/forgot-password",
                data={"_csrf": csrf, "email": "VERIFIED@example.com"},
            )

        self.assertEqual(response.status_code, 302)
        send_email.assert_called_once()
        message = send_email.call_args.args[2]
        token = re.search(r"/reset-password/([A-Za-z0-9_-]+)", message).group(1)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                """SELECT password_reset_token_hash FROM users
                   WHERE username='verified-user'"""
            ).fetchone()
            self.assertEqual(
                user["password_reset_token_hash"],
                hashlib.sha256(token.encode("utf-8")).hexdigest(),
            )
            self.assertNotEqual(user["password_reset_token_hash"], token)

        reset_url = f"/reset-password/{token}"
        reset_page = self.client.get(reset_url)
        self.assertEqual(reset_page.status_code, 200)
        with self.client.session_transaction() as session:
            csrf = session["_csrf"]

        short_password = self.client.post(
            reset_url,
            data={
                "_csrf": csrf,
                "new_password": "short",
                "confirm_password": "short",
            },
        )
        self.assertEqual(short_password.status_code, 200)
        self.assertIn(b"at least 10 characters", short_password.data)

        mismatch = self.client.post(
            reset_url,
            data={
                "_csrf": csrf,
                "new_password": "ReplacementPassword123",
                "confirm_password": "DifferentPassword123",
            },
        )
        self.assertEqual(mismatch.status_code, 200)
        self.assertIn(b"passwords do not match", mismatch.data)

        changed = self.client.post(
            reset_url,
            data={
                "_csrf": csrf,
                "new_password": "ReplacementPassword123",
                "confirm_password": "ReplacementPassword123",
            },
        )
        self.assertEqual(changed.status_code, 302)
        self.assertEqual(changed.headers["Location"], "/login")

        with firewatch.app.app_context():
            conn = firewatch.db()
            user = conn.execute(
                """SELECT password_hash, password_reset_token_hash,
                          password_reset_expires_at
                   FROM users WHERE username='verified-user'"""
            ).fetchone()
            self.assertTrue(check_password_hash(user["password_hash"], "ReplacementPassword123"))
            self.assertIsNone(user["password_reset_token_hash"])
            self.assertIsNone(user["password_reset_expires_at"])
            audit = conn.execute(
                """SELECT action, resource FROM audit_logs
                   WHERE actor_username='verified-user'"""
            ).fetchone()
            self.assertEqual(audit["action"], "password_reset")
            self.assertEqual(audit["resource"], "user_access")

        reused_link = self.client.get(reset_url)
        self.assertEqual(reused_link.status_code, 302)
        login = self.client.post(
            "/login",
            data={
                "username": "verified@example.com",
                "password": "ReplacementPassword123",
            },
        )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(login.headers["Location"], "/dashboard")

    def test_reset_request_is_generic_and_only_emails_verified_active_accounts(self):
        csrf = self.csrf_token()
        generic_message = (
            b"If an active account has that verified email address, "
            b"a password reset link will be sent."
        )

        with patch.object(firewatch, "send_email") as send_email:
            verified_response = self.client.post(
                "/forgot-password",
                data={"_csrf": csrf, "email": "verified@example.com"},
                follow_redirects=True,
            )
            unknown_response = self.client.post(
                "/forgot-password",
                data={"_csrf": csrf, "email": "unknown@example.com"},
                follow_redirects=True,
            )
            pending_response = self.client.post(
                "/forgot-password",
                data={"_csrf": csrf, "email": "pending@example.com"},
                follow_redirects=True,
            )

        self.assertIn(generic_message, verified_response.data)
        self.assertIn(generic_message, unknown_response.data)
        self.assertIn(generic_message, pending_response.data)
        send_email.assert_called_once()

    def test_expired_reset_link_is_rejected_and_invalidated(self):
        token = "expired-reset-token"
        with firewatch.app.app_context():
            conn = firewatch.db()
            conn.execute(
                """UPDATE users
                   SET password_reset_token_hash=?, password_reset_expires_at=?,
                       password_reset_requested_at=?
                   WHERE username='verified-user'""",
                (
                    hashlib.sha256(token.encode("utf-8")).hexdigest(),
                    (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            conn.commit()

        response = self.client.get(f"/reset-password/{token}")
        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                """SELECT password_reset_token_hash, password_reset_expires_at
                   FROM users WHERE username='verified-user'"""
            ).fetchone()
            self.assertIsNone(user["password_reset_token_hash"])
            self.assertIsNone(user["password_reset_expires_at"])
