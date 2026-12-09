import unittest

import app as firewatch


class PostgresTranslationTests(unittest.TestCase):
    def test_placeholders_and_flags(self):
        sql, wants_id = firewatch.translate_sql_for_postgres(
            "SELECT * FROM users WHERE id=? AND is_active=1"
        )
        self.assertEqual(sql, "SELECT * FROM users WHERE id=%s AND is_active = TRUE")
        self.assertFalse(wants_id)

    def test_acknowledged_by_is_untouched(self):
        sql, _ = firewatch.translate_sql_for_postgres(
            "UPDATE alerts SET acknowledged=1, acknowledged_by=? WHERE acknowledged=0"
        )
        self.assertIn("acknowledged = TRUE", sql)
        self.assertIn("acknowledged_by=%s", sql)
        self.assertIn("acknowledged = FALSE", sql)

    def test_nocase_and_like(self):
        sql, _ = firewatch.translate_sql_for_postgres(
            "SELECT * FROM users WHERE email=? COLLATE NOCASE AND is_active=1"
        )
        self.assertIn("LOWER(email) = LOWER(%s)", sql)
        sql, _ = firewatch.translate_sql_for_postgres("SELECT 1 WHERE unit_code LIKE ?")
        self.assertIn("ILIKE %s", sql)

    def test_insert_returns_id(self):
        sql, wants_id = firewatch.translate_sql_for_postgres(
            "INSERT INTO alerts(extinguisher_id,alert_type) VALUES(?,?)"
        )
        self.assertTrue(sql.endswith("RETURNING id"))
        self.assertTrue(wants_id)

    def test_row_behaves_like_sqlite_row(self):
        row = firewatch.PgRow(["id", "name"], (7, "x"))
        self.assertEqual((row[0], row["name"], dict(row), tuple(row)), (7, "x", {"id": 7, "name": "x"}, (7, "x")))
        with self.assertRaises(IndexError):
            row["missing"]

    def test_parse_utc_handles_naive_and_aware(self):
        self.assertIsNotNone(firewatch.parse_utc("2026-12-08T10:00:00").tzinfo)
        self.assertIsNotNone(firewatch.parse_utc("2026-12-08T10:00:00+00:00").tzinfo)


if __name__ == "__main__":
    unittest.main()
