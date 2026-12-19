import os
import tempfile
import unittest

import app as firewatch


class SensorReportTests(unittest.TestCase):
    def setUp(self):
        self.original_db_path = firewatch.DB_PATH
        self.temp_dir = tempfile.TemporaryDirectory()
        firewatch.DB_PATH = os.path.join(self.temp_dir.name, "test.db")
        firewatch.init_db()
        self.client = firewatch.app.test_client()

    def tearDown(self):
        firewatch.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def report(self, payload):
        return self.client.post("/api/report", json=payload)

    def valid_payload(self, **overrides):
        payload = {
            "bracket": "BR-TEST",
            "location": "Branch lobby",
            "tag": "none",
            "weight": 7.0,
            "tilt": 0.0,
            "removed": False,
            "status": "Normal",
            "daysSinceInspection": 0,
            "time": 1700000000,
        }
        payload.update(overrides)
        return payload

    def test_report_creates_unit_and_persists_report_fields(self):
        response = self.report(self.valid_payload(status="Inspection due"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["normalized_status"], "Needs Inspection")

        with firewatch.app.app_context():
            unit = firewatch.db().execute(
                "SELECT * FROM extinguishers WHERE bracket_id=?",
                ("BR-TEST",),
            ).fetchone()
            self.assertEqual(unit["status"], "Needs Inspection")
            self.assertEqual(unit["location"], "Branch lobby")
            self.assertEqual(unit["weight_kg"], 7.0)

    def test_report_updates_existing_bracket(self):
        with firewatch.app.app_context():
            conn = firewatch.db()
            conn.execute(
                """INSERT INTO extinguishers
                   (unit_code,building,floor,location,extinguisher_type,status,
                    weight_kg,min_weight_kg,bracket_id,notes,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("FW-1", "Branch", "1", "Old", "ABC Dry Chemical", "Normal",
                 7.0, 5.8, "BR-EXIST", "", "2025-01-01T00:00:00"),
            )
            conn.commit()

        response = self.report(self.valid_payload(
            bracket="BR-EXIST",
            location="New location",
            status="Removed",
            removed=True,
            weight=0.0,
        ))
        self.assertEqual(response.status_code, 200)

        with firewatch.app.app_context():
            unit = firewatch.db().execute(
                "SELECT * FROM extinguishers WHERE bracket_id=?",
                ("BR-EXIST",),
            ).fetchone()
            self.assertEqual(unit["location"], "New location")
            self.assertEqual(unit["status"], "Removed")
            self.assertEqual(unit["weight_kg"], 0.0)

    def test_zero_time_is_accepted(self):
        response = self.report(self.valid_payload(time=0))
        self.assertEqual(response.status_code, 200)

    def test_invalid_status_is_rejected(self):
        response = self.report(self.valid_payload(status="Bogus"))
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
