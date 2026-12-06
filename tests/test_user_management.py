import os
import tempfile
import unittest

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
        response = self.client.post(
            "/admin/users/2/delete",
            data={"_csrf": "test-token"},
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT id FROM users WHERE id=2"
            ).fetchone()
            self.assertIsNone(user)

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


if __name__ == "__main__":
    unittest.main()
