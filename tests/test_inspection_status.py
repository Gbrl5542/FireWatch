import os
import tempfile
import unittest
from datetime import date, timedelta

import app as firewatch


class InspectionStatusTests(unittest.TestCase):
    def setUp(self):
        self.original_db_path = firewatch.DB_PATH
        self.temp_dir = tempfile.TemporaryDirectory()
        firewatch.DB_PATH = os.path.join(self.temp_dir.name, "test.db")
        firewatch.init_db()
        with firewatch.app.app_context():
            conn = firewatch.db()
            role_id = conn.execute(
                "SELECT id FROM roles WHERE role_key='safety_officer'"
            ).fetchone()["id"]
            conn.execute(
                """INSERT INTO users(username,password_hash,full_name,role,role_id)
                   VALUES('officer', 'unused', 'Safety Officer', 'Safety Officer', ?)""",
                (role_id,),
            )
            conn.commit()
        self.client = firewatch.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 2
            session["username"] = "officer"
            session["full_name"] = "Safety Officer"
            session["role"] = "Safety Officer"
            session["_csrf"] = "test-token"

    def tearDown(self):
        firewatch.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def test_sidebar_prototype_notice_is_removed(self):
        response = self.client.get("/extinguishers")

        self.assertNotIn(b"Prototype mode", response.data)
        self.assertNotIn(b"Not connected to bank systems", response.data)

    def test_undercharged_result_updates_extinguisher_status(self):
        response = self.client.post(
            "/inspections",
            data={
                "_csrf": "test-token",
                "extinguisher_id": "1",
                "inspection_date": date.today().isoformat(),
                "result": "Undercharged",
                "measured_weight": "6.5",
                "notes": "Undercharged result selected",
            },
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            unit = firewatch.db().execute(
                "SELECT status FROM extinguishers WHERE id = 1"
            ).fetchone()
            self.assertEqual(unit["status"], "Undercharged")

    def test_every_extinguisher_has_5_8kg_minimum_weight(self):
        with firewatch.app.app_context():
            units = firewatch.db().execute(
                "SELECT min_weight_kg FROM extinguishers"
            ).fetchall()
            self.assertTrue(units)
            self.assertTrue(all(unit["min_weight_kg"] == 5.8 for unit in units))

    def test_normal_result_updates_status_when_weight_meets_minimum(self):
        response = self.client.post(
            "/inspections",
            data={
                "_csrf": "test-token",
                "extinguisher_id": "2",
                "inspection_date": date.today().isoformat(),
                "result": "Normal",
                "measured_weight": "5.8",
                "notes": "Normal",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertIn("unit_id=2", response.location)
        self.assertIn("selected_only=1", response.location)
        with firewatch.app.app_context():
            unit = firewatch.db().execute(
                "SELECT status FROM extinguishers WHERE id = 2"
            ).fetchone()
            inspection = firewatch.db().execute(
                "SELECT result FROM inspections "
                "WHERE extinguisher_id = 2 ORDER BY id DESC LIMIT 1"
            ).fetchone()
            self.assertEqual(unit["status"], "Normal")
            self.assertEqual(inspection["result"], "Normal")

    def test_latest_inspection_result_can_be_edited_and_updates_status_and_alerts(self):
        with firewatch.app.app_context():
            conn = firewatch.db()
            cursor = conn.execute(
                """INSERT INTO inspections
                   (extinguisher_id, inspector, inspection_date, result, measured_weight, notes)
                   VALUES(1, 'Demo Safety Administrator', ?, 'Normal', 6.5, '')""",
                (date.today().isoformat(),),
            )
            inspection_id = cursor.lastrowid
            conn.commit()

        log_response = self.client.get("/inspections")
        self.assertIn(
            f'href="/inspections/{inspection_id}/edit"'.encode(),
            log_response.data,
        )
        edit_response = self.client.get(f"/inspections/{inspection_id}/edit")
        self.assertEqual(edit_response.status_code, 200)

        update_response = self.client.post(
            f"/inspections/{inspection_id}/edit",
            data={
                "_csrf": "test-token",
                "inspection_date": date.today().isoformat(),
                "result": "Undercharged",
                "measured_weight": "4.0",
                "notes": "Weight below minimum",
            },
        )
        self.assertEqual(update_response.status_code, 302)

        with firewatch.app.app_context():
            conn = firewatch.db()
            inspection = conn.execute(
                "SELECT result FROM inspections WHERE id=?",
                (inspection_id,),
            ).fetchone()
            unit = conn.execute(
                "SELECT status FROM extinguishers WHERE id=1"
            ).fetchone()
            alert = conn.execute(
                "SELECT alert_type, state FROM alerts WHERE extinguisher_id=1"
            ).fetchone()
            self.assertEqual(inspection["result"], "Undercharged")
            self.assertEqual(unit["status"], "Undercharged")
            self.assertEqual(alert["alert_type"], "Undercharged")
            self.assertEqual(alert["state"], "Open")

        resolve_response = self.client.post(
            f"/inspections/{inspection_id}/edit",
            data={
                "_csrf": "test-token",
                "inspection_date": date.today().isoformat(),
                "result": "Normal",
                "measured_weight": "6.5",
                "notes": "",
            },
        )
        self.assertEqual(resolve_response.status_code, 302)

        with firewatch.app.app_context():
            conn = firewatch.db()
            inspection = conn.execute(
                "SELECT result FROM inspections WHERE id=?",
                (inspection_id,),
            ).fetchone()
            unit = conn.execute(
                "SELECT status FROM extinguishers WHERE id=1"
            ).fetchone()
            alert = conn.execute(
                "SELECT state FROM alerts WHERE extinguisher_id=1"
            ).fetchone()
            self.assertEqual(inspection["result"], "Normal")
            self.assertEqual(unit["status"], "Normal")
            self.assertEqual(alert["state"], "Resolved")

    def test_editing_inspection_reconciles_status_to_latest_inspection(self):
        with firewatch.app.app_context():
            conn = firewatch.db()
            today = date.today()
            cursor = conn.execute(
                """INSERT INTO inspections
                   (extinguisher_id, inspector, inspection_date, result, measured_weight, notes)
                   VALUES(1, 'Demo Safety Administrator', ?, 'Normal', 6.5, '')""",
                ((today - timedelta(days=1)).isoformat(),),
            )
            old_inspection_id = cursor.lastrowid
            conn.execute(
                """INSERT INTO inspections
                   (extinguisher_id, inspector, inspection_date, result, measured_weight, notes)
                   VALUES(1, 'Demo Safety Administrator', ?, 'Undercharged', 4.0, 'Low weight')""",
                (today.isoformat(),),
            )
            conn.execute(
                "UPDATE extinguishers SET status='Normal' WHERE id=1"
            )
            conn.commit()

        response = self.client.post(
            f"/inspections/{old_inspection_id}/edit",
            data={
                "_csrf": "test-token",
                "inspection_date": (date.today() - timedelta(days=1)).isoformat(),
                "result": "Normal",
                "measured_weight": "6.5",
                "notes": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        with firewatch.app.app_context():
            unit = firewatch.db().execute(
                "SELECT status, weight_kg FROM extinguishers WHERE id=1"
            ).fetchone()
            self.assertEqual(unit["status"], "Undercharged")
            self.assertEqual(unit["weight_kg"], 4.0)


if __name__ == "__main__":
    unittest.main()
