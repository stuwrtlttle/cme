"""Opt-in PostgreSQL known-mitigation migration tests for a disposable database."""
import copy
import json
import os
from pathlib import Path
import unittest

DSN = os.environ.get('CME_TEST_POSTGRES_DSN')
ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(DSN, 'requires an explicitly provided disposable PostgreSQL database')
class PostgreSQLMitigationTests(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg.rows import dict_row
        from src import db_postgres
        self.db = db_postgres
        self.conn = psycopg.connect(DSN, row_factory=dict_row)
        self.addCleanup(self.conn.close)

    def test_new_and_legacy_entries_preserve_structured_verification(self):
        self.db.init_db(self.conn)
        source = json.loads((ROOT / 'data/entries/CME-101.json').read_text())
        source['function_id'] = None
        self.db.insert_entry(self.conn, source)
        result = self.db.get_entry(self.conn, 'CME-101')
        self.assertEqual(result['known_mitigations'], source['known_mitigations'])
        self.assertNotIn('remediation', result)
        legacy = copy.deepcopy(source)
        legacy['remediation'] = legacy.pop('known_mitigations')
        self.db.insert_entry(self.conn, legacy)
        self.assertEqual(self.db.get_entry(self.conn, 'CME-101')['known_mitigations'], legacy['remediation'])
        conflict = copy.deepcopy(source)
        conflict['remediation'] = []
        with self.assertRaises(ValueError):
            self.db.insert_entry(self.conn, conflict)
        self.assertEqual(self.db.get_entry(self.conn, 'CME-101')['known_mitigations'], source['known_mitigations'])

    def test_existing_table_is_upgraded_without_losing_rows(self):
        self.conn.execute('CREATE SCHEMA legacy_test')
        self.conn.execute('SET search_path TO legacy_test')
        self.conn.execute('''CREATE TABLE remediation_variants (
            id SERIAL PRIMARY KEY, cme_id TEXT NOT NULL, variant_id TEXT NOT NULL, name TEXT NOT NULL,
            platform TEXT NOT NULL, precondition TEXT, verify TEXT, references_json TEXT, variant_order INTEGER NOT NULL DEFAULT 0)''')
        self.conn.execute("INSERT INTO remediation_variants (cme_id,variant_id,name,platform) VALUES ('CME-101','legacy','Legacy','linux')")
        self.db.init_db(self.conn)
        self.assertEqual(self.conn.execute('SELECT variant_id, verification_json FROM remediation_variants').fetchone(),
                         {'variant_id': 'legacy', 'verification_json': None})
