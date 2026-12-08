import os
import re
import tempfile
import unittest
from unittest.mock import patch

import app as firewatch


class DashboardAlertTests(unittest.TestCase):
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
            session["user_id"] = 1
            session["username"] = "admin"
            session["full_name"] = "Demo Safety Administrator"
            session["role"] = "Administrator"
            session["_csrf"] = "test-token"

    def tearDown(self):
        firewatch.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def test_dashboard_shows_only_alerts_awaiting_acknowledgement(self):
        with firewatch.app.app_context():
            conn = firewatch.db()
            conn.execute(
                "UPDATE extinguishers SET status='Normal' WHERE id IN (3, 4)"
            )
            conn.executemany(
                """INSERT INTO alerts
                   (extinguisher_id, alert_type, message, created_at, acknowledged, state, acknowledged_by)
                   VALUES(1, 'Test', 'Test alert', '2026-01-01', ?, ?, ?)""",
                [
                    (0, "Open", None),
                    (0, "Acknowledged", "Safety Officer"),
                    (1, "Open", None),
                    (0, "Resolved", None),
                ],
            )
            conn.commit()

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Open alerts", response.data)
        self.assertIn(b"Awaiting acknowledgement", response.data)
        self.assertIn(b'href="/alerts?state=Open"', response.data)
        match = re.search(
            rb'class="stat-card open-alerts-card".*?<strong>(\d+)</strong>',
            response.data,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), b"1")

    def test_undercharged_and_removed_statuses_create_open_alerts(self):
        with self.client.session_transaction() as session:
            session["user_id"] = 2
            session["username"] = "officer"
            session["full_name"] = "Safety Officer"
            session["role"] = "Safety Officer"
        with firewatch.app.app_context():
            conn = firewatch.db()
            conn.execute("UPDATE extinguishers SET status='Normal' WHERE id=4")
            conn.commit()

        response = self.client.post(
            "/extinguishers/1/edit",
            data={
                "_csrf": "test-token",
                "unit_code": "RCBC-FE-001",
                "building": "RCBC Demo Branch",
                "floor": "Ground Floor",
                "location": "Lobby near entrance",
                "extinguisher_type": "ABC Dry Chemical",
                "bracket_id": "",
                "last_inspection": "",
                "notes": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        dashboard_response = self.client.get("/dashboard")
        self.assertEqual(dashboard_response.status_code, 200)
        match = re.search(
            rb'class="stat-card open-alerts-card".*?<strong>(\d+)</strong>',
            dashboard_response.data,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), b"2")

        alert_response = self.client.get("/alerts?state=Open")
        self.assertEqual(alert_response.status_code, 200)
        self.assertIn(b"Undercharged", alert_response.data)
        self.assertIn(b"Removed", alert_response.data)

        with firewatch.app.app_context():
            conn = firewatch.db()
            alert_types = conn.execute(
                """SELECT alert_type, message FROM alerts
                   WHERE extinguisher_id IN (1, 3) AND state='Open'
                   ORDER BY extinguisher_id"""
            ).fetchall()
            self.assertEqual([row["alert_type"] for row in alert_types], ["Removed", "Undercharged"])
            self.assertEqual(
                alert_types[0]["message"],
                "Extinguisher is not secured in its bracket.",
            )

    def test_new_status_alerts_are_emailed_to_verified_users_once(self):
        with firewatch.app.app_context():
            firewatch.db().execute(
                "UPDATE users SET email='verified@example.com', email_verified=1 WHERE id=2"
            )
            firewatch.db().commit()

        with patch.object(firewatch, "send_email") as send_email:
            response = self.client.get("/dashboard")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(send_email.call_count, 2)

            second_response = self.client.get("/dashboard")
            self.assertEqual(second_response.status_code, 200)
            self.assertEqual(send_email.call_count, 2)

        self.assertEqual(
            {call.args[0] for call in send_email.call_args_list},
            {"verified@example.com"},
        )
        self.assertTrue(
            all("FireWatch status alert:" in call.args[1] for call in send_email.call_args_list)
        )


if __name__ == "__main__":
    unittest.main()
