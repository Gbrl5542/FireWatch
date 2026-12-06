import os
import sqlite3
import tempfile
import unittest

import app as firewatch


class RbacTests(unittest.TestCase):
    def setUp(self):
        self.original_db_path = firewatch.DB_PATH
        self.temp_dir = tempfile.TemporaryDirectory()
        firewatch.DB_PATH = os.path.join(self.temp_dir.name, "test.db")
        firewatch.init_db()
        with firewatch.app.app_context():
            conn = firewatch.db()
            for username, role_key, role_name in (
                ("officer", "safety_officer", "Safety Officer"),
                ("auditor", "audit", "Auditor"),
                ("reporter", "field_reporter", "Field Reporter"),
            ):
                role_id = conn.execute(
                    "SELECT id FROM roles WHERE role_key=?", (role_key,)
                ).fetchone()["id"]
                conn.execute(
                    """INSERT INTO users(username,password_hash,full_name,role,role_id)
                       VALUES(?, 'unused', ?, ?, ?)""",
                    (username, username.title(), role_name, role_id),
                )
            conn.commit()
        self.client = firewatch.app.test_client()

    def tearDown(self):
        firewatch.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def authenticate_as(self, username):
        with firewatch.app.app_context():
            user = firewatch.db().execute(
                "SELECT id, username, full_name, role FROM users WHERE username=?",
                (username,),
            ).fetchone()
        with self.client.session_transaction() as session:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            session["_csrf"] = "test-token"

    def test_admin_cannot_modify_operational_records(self):
        self.authenticate_as("admin")
        response = self.client.post(
            "/extinguishers/1/edit",
            data={
                "_csrf": "test-token",
                "unit_code": "RCBC-FE-001",
                "building": "Other",
                "floor": "Ground Floor",
                "location": "Lobby",
                "extinguisher_type": "ABC Dry Chemical",
                "bracket_id": "BR-001",
                "last_inspection": "",
                "notes": "",
            },
        )

        self.assertEqual(response.status_code, 403)
        self.assertIn(b"extinguishers:update", response.data)

    def test_safety_officer_can_update_records_and_action_is_audited(self):
        self.authenticate_as("officer")
        response = self.client.post(
            "/extinguishers/1/edit",
            data={
                "_csrf": "test-token",
                "unit_code": "RCBC-FE-001",
                "building": "Updated Branch",
                "floor": "Ground Floor",
                "location": "Lobby",
                "extinguisher_type": "ABC Dry Chemical",
                "bracket_id": "BR-001",
                "last_inspection": "",
                "notes": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            conn = firewatch.db()
            unit = conn.execute(
                "SELECT building FROM extinguishers WHERE id=1"
            ).fetchone()
            audit = conn.execute(
                """SELECT action, resource, previous_vs_new_values FROM audit_logs
                   WHERE actor_username='officer' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            self.assertEqual(unit["building"], "Updated Branch")
            self.assertEqual(audit["action"], "update")
            self.assertEqual(audit["resource"], "edit_extinguisher")
            self.assertIn("RCBC Demo Branch", audit["previous_vs_new_values"])

    def test_auditor_is_read_only_but_can_export_and_review(self):
        self.authenticate_as("auditor")
        with firewatch.app.app_context():
            firewatch.db().execute(
                """INSERT INTO inspections
                   (extinguisher_id, inspector, inspection_date, result, notes)
                   VALUES(1, 'Auditor test', '2026-01-01', 'Normal', '=1+1')"""
            )
            firewatch.db().commit()

        self.assertEqual(self.client.get("/admin/users").status_code, 200)
        dashboard = self.client.get("/dashboard")
        extinguisher_page = self.client.get("/extinguishers")
        inspection_page = self.client.get("/inspections")
        alerts_page = self.client.get("/alerts")
        self.assertEqual(inspection_page.status_code, 200)
        self.assertNotIn("＋ Record inspection".encode(), dashboard.data)
        self.assertNotIn(b">Inspect</a>", extinguisher_page.data)
        self.assertNotIn(b"Record an inspection", inspection_page.data)
        self.assertNotIn(b"Save inspection", inspection_page.data)
        self.assertNotIn(b">Acknowledge</button>", alerts_page.data)
        self.assertNotIn(b"Acknowledge all", alerts_page.data)
        self.assertNotIn(b"Record inspection", alerts_page.data)
        self.assertIn(b"Undercharged", alerts_page.data)

        blocked_inspection = self.client.post(
            "/inspections",
            data={
                "_csrf": "test-token",
                "extinguisher_id": "1",
                "inspection_date": "2026-01-01",
                "result": "Normal",
                "measured_weight": "6.5",
                "notes": "",
            },
        )
        self.assertEqual(blocked_inspection.status_code, 403)

        denied = self.client.post(
            "/admin/users",
            data={
                "_csrf": "test-token",
                "username": "blocked",
                "password": "LongEnoughPassword123",
                "full_name": "Blocked",
                "role": "Safety Officer",
            },
        )
        self.assertEqual(denied.status_code, 403)
        self.assertIn(b"users:create", denied.data)

        export = self.client.get("/admin/audit-logs/export.csv")
        self.assertEqual(export.status_code, 200)
        self.assertIn(b"previous_vs_new_values", export.data)
        with firewatch.app.app_context():
            exported = firewatch.db().execute(
                """SELECT action, resource FROM audit_logs
                   WHERE actor_username='auditor' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
            self.assertEqual((exported["action"], exported["resource"]),
                             ("export", "system_audit_logs"))
            csv_export = self.client.get("/reports/export.csv")
            self.assertEqual(csv_export.status_code, 200)
            self.assertIn(b"'=1+1", csv_export.data)

    def test_audit_role_has_no_create_update_or_delete_grants(self):
        with firewatch.app.app_context():
            grants = firewatch.db().execute(
                """SELECT p.code FROM role_permissions rp
                   JOIN roles r ON r.id=rp.role_id
                   JOIN permissions p ON p.id=rp.permission_id
                   WHERE r.role_key='audit'"""
            ).fetchall()
        self.assertFalse(
            any(code["code"].endswith((":create", ":update", ":delete")) for code in grants)
        )
        grant_codes = {code["code"] for code in grants}
        self.assertTrue({
            "user_access:export", "system_settings:export", "incidents:export",
            "checklists:export", "capa:export", "system_audit_logs:export",
        }.issubset(grant_codes))

        with firewatch.app.app_context():
            reporter = firewatch.db().execute(
                """SELECT p.code FROM role_permissions rp
                   JOIN roles r ON r.id=rp.role_id
                   JOIN permissions p ON p.id=rp.permission_id
                   WHERE r.role_key='field_reporter'"""
            ).fetchall()
        reporter_codes = {code["code"] for code in reporter}
        self.assertIn("incidents:read_own", reporter_codes)
        self.assertIn("checklists:read_assigned", reporter_codes)
        self.assertIn("checklists:complete_assigned", reporter_codes)
        self.assertNotIn("checklists:read", reporter_codes)

    def test_audit_logs_cannot_be_updated_or_deleted_in_sqlite(self):
        with firewatch.app.app_context():
            conn = firewatch.db()
            conn.execute(
                """INSERT INTO audit_logs
                   (user_id, actor_username, action, resource, created_at)
                   VALUES(1, 'admin', 'test', 'test', '2026-01-01T00:00:00')"""
            )
            conn.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE audit_logs SET action='changed' WHERE id=1")
            conn.rollback()
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM audit_logs WHERE id=1")


if __name__ == "__main__":
    unittest.main()
