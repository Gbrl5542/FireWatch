import os
import re
import tempfile
import unittest
from unittest.mock import patch

import app as firewatch
from werkzeug.security import check_password_hash, generate_password_hash


class UserManagementTests(unittest.TestCase):
    def setUp(self):
        self.original_db_path = firewatch.DB_PATH
        self.temp_dir = tempfile.TemporaryDirectory()
        firewatch.DB_PATH = os.path.join(self.temp_dir.name, "test.db")
        firewatch.init_db()
        with firewatch.app.app_context():
            firewatch.db().execute(
                "INSERT INTO users(username,password_hash,full_name,role) VALUES(?,?,?,?)",
                ("officer", generate_password_hash("InitialPass123"), "Safety Officer", "Safety Officer"),
            )
            firewatch.db().commit()
        self.client = firewatch.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 1
            session["username"] = "admin"
            session["full_name"] = "Demo Safety Administrator"
            session["role"] = "Administrator"
            session["_csrf"] = "test-token"

    def tearDown(self):
        firewatch.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def test_admin_can_edit_user_and_reset_password(self):
        edit_page = self.client.get("/admin/users/2/edit")
        self.assertEqual(edit_page.status_code, 200)
        self.assertIn(b"Leave the password blank", edit_page.data)

        response = self.client.post(
            "/admin/users/2/edit",
            data={
                "_csrf": "test-token",
                "username": "auditor",
                "full_name": "Branch Auditor",
                "role": "Auditor",
                "password": "ReplacementPass123",
            },
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT username, full_name, role, password_hash FROM users WHERE id=2"
            ).fetchone()
            self.assertEqual(user["username"], "auditor")
            self.assertEqual(user["full_name"], "Branch Auditor")
            self.assertEqual(user["role"], "Auditor")
            self.assertTrue(check_password_hash(user["password_hash"], "ReplacementPass123"))

    def test_admin_can_delete_another_user(self):
        with firewatch.app.app_context():
            conn = firewatch.db()
            conn.execute(
                """INSERT INTO audit_logs
                   (user_id, actor_username, action, resource, created_at)
                   VALUES(2, 'officer', 'login', 'login', '2026-01-01T10:00:00')"""
            )
            conn.commit()

        response = self.client.post(
            "/admin/users/2/delete",
            data={"_csrf": "test-token"},
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT username, full_name, email, is_active FROM users WHERE id=2"
            ).fetchone()
            self.assertEqual(user["username"], "deleted-user-2")
            self.assertEqual(user["full_name"], "Deleted user")
            self.assertIsNone(user["email"])
            self.assertEqual(user["is_active"], 0)
            audit_entry = firewatch.db().execute(
                """SELECT user_id, actor_username, action FROM audit_logs
                   WHERE actor_username='officer'"""
            ).fetchone()
            self.assertEqual(audit_entry["user_id"], 2)
            self.assertEqual(audit_entry["action"], "login")

        login_response = firewatch.app.test_client().post(
            "/login",
            data={"username": "officer", "password": "InitialPass123"},
        )
        self.assertEqual(login_response.status_code, 200)
        self.assertIn(b"Invalid username or password", login_response.data)
        users_response = self.client.get("/admin/users")
        self.assertNotIn(b"deleted-user-2", users_response.data)

    def test_last_admin_cannot_be_demoted(self):
        response = self.client.post(
            "/admin/users/1/edit",
            data={
                "_csrf": "test-token",
                "username": "admin",
                "full_name": "Demo Safety Administrator",
                "role": "Safety Officer",
                "password": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT role FROM users WHERE id=1"
            ).fetchone()
            self.assertEqual(user["role"], "Administrator")

    def test_user_list_shows_edit_and_delete_actions(self):
        response = self.client.get("/admin/users")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Edit", response.data)
        self.assertIn(b"Delete", response.data)
        self.assertIn(b"Email missing", response.data)

    def test_new_user_must_verify_email_before_signing_in(self):
        with patch.object(firewatch, "send_email") as send_email:
            response = self.client.post(
                "/admin/users",
                data={
                    "_csrf": "test-token",
                    "username": "newuser",
                    "full_name": "New User",
                    "email": "newuser@example.com",
                    "password": "TemporaryPass123",
                    "role": "Safety Officer",
                },
            )

        self.assertEqual(response.status_code, 302)
        send_email.assert_called_once()
        token = re.search(
            r"/verify-email/([A-Za-z0-9_-]+)",
            send_email.call_args.args[2],
        ).group(1)

        login_client = firewatch.app.test_client()
        login_response = login_client.post(
            "/login",
            data={"username": "newuser", "password": "TemporaryPass123"},
        )
        self.assertEqual(login_response.status_code, 200)
        self.assertIn(b"has not been verified", login_response.data)

        verify_page = self.client.get(f"/verify-email/{token}")
        self.assertEqual(verify_page.status_code, 200)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT email_verified FROM users WHERE username='newuser'"
            ).fetchone()
            self.assertEqual(user["email_verified"], 0)
        verify_response = self.client.post(
            f"/verify-email/{token}",
            data={"_csrf": "test-token"},
        )
        self.assertEqual(verify_response.status_code, 200)
        self.assertIn(b"Email verified", verify_response.data)
        self.assertIn(b"Sign in", verify_response.data)
        self.assertNotIn(b"Welcome back", verify_response.data)
        self.assertNotIn(b'name="password"', verify_response.data)
        second_verify_response = self.client.get(f"/verify-email/{token}")
        self.assertEqual(second_verify_response.status_code, 302)

        login_response = login_client.post(
            "/login",
            data={"username": "newuser", "password": "TemporaryPass123"},
        )
        self.assertEqual(login_response.status_code, 302)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT email_verified FROM users WHERE username='newuser'"
            ).fetchone()
            self.assertEqual(user["email_verified"], 1)

    def test_smtp_configuration_error_is_shown_to_admin(self):
        with patch.object(
            firewatch,
            "send_email",
            side_effect=firewatch.EmailConfigurationError(
                "Email is not configured. Set MAIL_SERVER and MAIL_DEFAULT_SENDER in .env."
            ),
        ):
            response = self.client.post(
                "/admin/users",
                data={
                    "_csrf": "test-token",
                    "username": "pending",
                    "full_name": "Pending User",
                    "email": "pending@example.com",
                    "password": "TemporaryPass123",
                    "role": "Safety Officer",
                },
                follow_redirects=True,
            )

        self.assertIn(b"MAIL_SERVER and MAIL_DEFAULT_SENDER", response.data)
        self.assertIn(b"Correct the settings and resend", response.data)

    def test_admin_cannot_delete_own_account(self):
        response = self.client.post(
            "/admin/users/1/delete",
            data={"_csrf": "test-token"},
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT id FROM users WHERE id=1"
            ).fetchone()
            self.assertIsNotNone(user)


class EmailDeliveryTests(unittest.TestCase):
    def test_send_email_reports_missing_smtp_configuration(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "MAIL_SERVER and MAIL_DEFAULT_SENDER"):
                firewatch.send_email("user@example.com", "Subject", "Body")

    def test_send_email_uses_starttls_and_authentication_when_configured(self):
        mail_settings = {
            "MAIL_SERVER": "smtp.example.com",
            "MAIL_PORT": "587",
            "MAIL_DEFAULT_SENDER": "firewatch@example.com",
            "MAIL_USE_TLS": "true",
            "MAIL_USE_SSL": "false",
            "MAIL_USERNAME": "firewatch",
            "MAIL_PASSWORD": "smtp-secret",
        }
        with patch.dict(os.environ, mail_settings, clear=True):
            with patch.object(firewatch.smtplib, "SMTP") as smtp_factory:
                smtp = smtp_factory.return_value.__enter__.return_value

                firewatch.send_email("user@example.com", "Subject", "Body")

        smtp_factory.assert_called_once_with("smtp.example.com", 587, timeout=15)
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with("firewatch", "smtp-secret")
        smtp.send_message.assert_called_once()


if __name__ == "__main__":
    unittest.main()
