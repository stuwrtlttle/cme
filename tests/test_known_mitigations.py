"""Known-mitigation schema, migration, persistence and public API tests."""
import asyncio
import copy
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

from jsonschema import Draft202012Validator
from src import db, server

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / 'schema/cme-entry.schema.json').read_text())


class MitigationSchemaTests(unittest.TestCase):
    def setUp(self):
        self.validator = Draft202012Validator(SCHEMA)
        self.entry = json.loads((ROOT / 'data/entries/CME-101.json').read_text())

    def test_pilot_structured_metadata_is_schema_valid(self):
        self.assertEqual(list(self.validator.iter_errors(self.entry)), [])
        spec = self.entry['known_mitigations'][0]['verification']
        self.assertEqual(spec['state'], 'structured')
        self.assertEqual(spec['review_status'], 'unreviewed')
        self.assertEqual(spec['checks'][0]['probe']['type'], 'linux_sysctl')

    def test_legacy_alias_valid_but_both_rejected(self):
        old = copy.deepcopy(self.entry)
        old['remediation'] = old.pop('known_mitigations')
        self.assertEqual(list(self.validator.iter_errors(old)), [])
        old['known_mitigations'] = copy.deepcopy(old['remediation'])
        self.assertTrue(list(self.validator.iter_errors(old)))

    def test_structured_requires_explicit_expected_states_and_context(self):
        for field in ('scope', 'review_status', 'checks', 'aggregation', 'limitations', 'basis', 'target_inputs'):
            item = copy.deepcopy(self.entry)
            del item['known_mitigations'][0]['verification'][field]
            with self.subTest(field=field):
                self.assertTrue(list(self.validator.iter_errors(item)))
        item = copy.deepcopy(self.entry)
        check = item['known_mitigations'][0]['verification']['checks'][0]
        for state in ('enabled', 'disabled', 'partial'):
            check.pop(state, None)
        self.assertTrue(list(self.validator.iter_errors(item)))

    def test_needs_review_cannot_be_silent(self):
        item = copy.deepcopy(self.entry)
        item['known_mitigations'][0]['verification'] = {'state': 'needs_review'}
        self.assertTrue(list(self.validator.iter_errors(item)))
        item['known_mitigations'][0]['verification']['reason'] = 'Expected states require review.'
        self.assertEqual(list(self.validator.iter_errors(item)), [])

    def test_repository_entries_use_canonical_name_and_have_review_state(self):
        count = 0
        structured = 0
        for path in (ROOT / 'data/entries').glob('CME-*.json'):
            item = json.loads(path.read_text())
            self.assertNotIn('remediation', item, path.name)
            for mitigation in item.get('known_mitigations', []):
                count += 1
                self.assertIn(mitigation['verification']['state'], ('structured', 'needs_review'))
                structured += mitigation['verification']['state'] == 'structured'
        self.assertGreaterEqual(count, 158)
        self.assertGreaterEqual(structured, 13)


class SQLiteMitigationTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:')
        self.conn.row_factory = sqlite3.Row
        db.init_db(self.conn)
        self.addCleanup(self.conn.close)

    def test_canonical_roundtrip_preserves_verification(self):
        entry = json.loads((ROOT / 'data/entries/CME-101.json').read_text())
        db.insert_entry(self.conn, entry)
        result = db.get_entry(self.conn, 'CME-101')
        self.assertEqual(result['known_mitigations'], entry['known_mitigations'])
        self.assertNotIn('remediation', result)

    def test_legacy_ingestion_roundtrips_to_canonical(self):
        entry = json.loads((ROOT / 'data/entries/CME-101.json').read_text())
        entry['remediation'] = entry.pop('known_mitigations')
        db.insert_entry(self.conn, entry)
        self.assertEqual(db.get_entry(self.conn, 'CME-101')['known_mitigations'], entry['remediation'])

    def test_conflicting_aliases_rejected_before_mutation(self):
        entry = json.loads((ROOT / 'data/entries/CME-101.json').read_text())
        db.insert_entry(self.conn, entry)
        entry['remediation'] = []
        with self.assertRaises(ValueError):
            db.insert_entry(self.conn, entry)
        self.assertEqual(len(db.get_entry(self.conn, 'CME-101')['known_mitigations']), 2)

    def test_existing_database_gets_non_destructive_column(self):
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        self.addCleanup(conn.close)
        conn.execute('''CREATE TABLE remediation_variants (
            id INTEGER PRIMARY KEY, cme_id TEXT NOT NULL, variant_id TEXT NOT NULL, name TEXT NOT NULL,
            platform TEXT NOT NULL, precondition TEXT, verify TEXT, references_json TEXT, variant_order INTEGER NOT NULL DEFAULT 0)''')
        conn.execute("INSERT INTO remediation_variants (id,cme_id,variant_id,name,platform) VALUES (1,'CME-101','legacy','Legacy','linux')")
        db.init_db(conn)
        columns = {row['name'] for row in conn.execute('PRAGMA table_info(remediation_variants)')}
        self.assertIn('verification_json', columns)
        self.assertEqual(conn.execute('SELECT variant_id FROM remediation_variants WHERE id=1').fetchone()['variant_id'], 'legacy')


class ServerMitigationTests(unittest.TestCase):
    def test_new_and_legacy_tools_return_expected_keys(self):
        entry = json.loads((ROOT / 'data/entries/CME-101.json').read_text())
        with patch.object(server, '_run_db', new=AsyncMock(return_value=entry)):
            new = json.loads(asyncio.run(server.get_known_mitigations('cme-101', 'linux')))
            old = json.loads(asyncio.run(server.get_remediation_commands('cme-101', 'linux')))
        self.assertEqual(len(new['known_mitigations']), 1)
        self.assertEqual(old['remediation'], new['known_mitigations'])
        self.assertIn('verification', new['known_mitigations'][0])
        self.assertNotIn('known_mitigations', old)
        with patch.object(server, '_run_db', new=AsyncMock(return_value=entry)):
            empty = json.loads(asyncio.run(server.get_remediation_commands('CME-101', 'macos')))
        self.assertIn('No remediation data', empty['message'])
