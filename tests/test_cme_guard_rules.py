"""Compiled rule artifacts and structured, read-only verification."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from cme_guard import core, rules, structured_verification

ROOT = Path(__file__).resolve().parents[1]
FEDORA = {"system": "linux", "distribution": "fedora", "version": "45", "verification_platforms": ["linux"], "architecture": "aarch64"}


class RuleCompilerTests(unittest.TestCase):
    def setUp(self):
        self.rules = rules.compile_rules(str(ROOT), FEDORA)

    def test_sync_compiles_rules_not_full_taxonomy(self):
        doc = self.rules
        self.assertEqual(doc['artifact_type'], 'cme_guard_rules')
        self.assertNotIn('entries', doc)
        self.assertGreaterEqual(doc['generation']['ready'], 13)
        self.assertGreater(doc['generation']['needs_review'], 0)
        self.assertEqual(sum(doc['generation'].values()), sum(len(c['known_mitigations']) for c in doc['controls']))
        item = next(c for c in doc['controls'] if c['cme_id'] == 'CME-101')['known_mitigations'][0]
        self.assertEqual(item['rule']['id'], 'CME-101/sysctl-full-aslr')
        self.assertEqual(item['rule']['generation']['state'], 'ready')
        self.assertEqual(item['rule']['source']['cme_id'], 'CME-101')
        self.assertEqual(len(item['rule']['source']['entry_sha256']), 64)
        self.assertEqual(item['rule']['verification']['review_status'], 'unreviewed')
        self.assertNotIn('cvss_vector_impacts', item)
        self.assertNotIn('verification', next(c for c in doc['controls'] if c['cme_id'] == 'CME-101'))

    def test_old_remote_taxonomy_is_accepted_without_inventing_verification(self):
        entries, _ = __import__('cme_guard.taxonomy_sync', fromlist=['load_local']).load_local(str(ROOT))
        legacy = copy.deepcopy(entries)
        for e in legacy:
            if 'known_mitigations' in e:
                e['remediation'] = e.pop('known_mitigations')
                for item in e['remediation']:
                    item.pop('verification', None)
        with mock.patch('cme_guard.taxonomy_sync.fetch_remote', return_value=legacy):
            report = rules.compile_rules('https://example.test/api', FEDORA)
        self.assertEqual(report['generation']['ready'], 0)
        self.assertGreater(report['generation']['needs_review'], 0)

    def test_atomic_artifact_integrity_and_environment_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'rules.json'
            rules.save_rules(self.rules, path)
            self.assertEqual(rules.load_rules(path, FEDORA)['artifact_type'], 'cme_guard_rules')
            for changed in ({**FEDORA, 'version':'46'}, {**FEDORA, 'architecture':'x86_64'}, {**FEDORA, 'distribution':'rhel'}):
                with self.subTest(environment=changed), self.assertRaisesRegex(core.GuardError, 'changed since sync'):
                    rules.load_rules(path, changed)
            altered = json.loads(path.read_text())
            altered['controls'][0]['name'] = 'tampered'
            path.write_text(json.dumps(altered))
            with self.assertRaisesRegex(core.GuardError, 'changed since generation'):
                rules.load_rules(path, FEDORA)

    def test_failed_rule_replacement_preserves_existing_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'rules.json'
            rules.save_rules(self.rules, path)
            before = path.read_bytes()
            updated = copy.deepcopy(self.rules)
            updated['synced_at'] = 'newer'
            with mock.patch('cme_guard.rules.os.replace', side_effect=OSError('disk failure')):
                with self.assertRaisesRegex(core.GuardError, 'disk failure'):
                    rules.save_rules(updated, path)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(rules.load_rules(path, FEDORA)['artifact_type'], 'cme_guard_rules')
            self.assertEqual([p.name for p in path.parent.iterdir()], ['rules.json'])

    def test_compile_does_not_execute_taxonomy_commands(self):
        with mock.patch('subprocess.run', side_effect=AssertionError('must not execute commands')):
            result = rules.compile_rules(str(ROOT), FEDORA)
        self.assertGreater(result['coverage']['platform_matched'], 0)


class StructuredStatusTests(unittest.TestCase):
    def setUp(self):
        doc = json.loads((ROOT / 'data/entries/CME-101.json').read_text())
        self.spec = doc['known_mitigations'][0]['verification']

    def status(self, value, error=None, spec=None):
        with mock.patch('cme_guard.structured_verification.read_sysctl', return_value=(value, error)):
            return structured_verification.evaluate(spec or self.spec, FEDORA, 'now')

    def test_explicit_values_and_missing(self):
        for value, expected in [('2','enabled'),('1','partial'),('0','disabled'),('99','unknown')]:
            with self.subTest(value=value):
                status = self.status(value)
                self.assertEqual(status['state'], expected)
                self.assertEqual(status['review_status'], 'unreviewed')
                self.assertIn('persistence', status['scope'])
        self.assertEqual(self.status(None, 'access denied')['state'], 'unknown')

    def test_missing_or_unsupported_metadata_never_executes(self):
        for spec in (None, {'state':'needs_review','reason':'Needs curation'},
                     {**self.spec, 'checks':[{'id':'unsafe','probe':{'type':'command','argv':['touch','/tmp/x']},'enabled':{'values':['1']},'otherwise':'unknown'}]}):
            with self.subTest(spec=spec), mock.patch('cme_guard.structured_verification.read_sysctl') as read, \
                 mock.patch('subprocess.run', side_effect=AssertionError('never execute commands')):
                self.assertEqual(structured_verification.evaluate(spec, FEDORA)['state'], 'unknown')
                read.assert_not_called()

    def test_overlap_and_invalid_key_are_rejected_before_reading(self):
        for change in ('overlap', 'key'):
            spec = copy.deepcopy(self.spec)
            if change == 'overlap':
                spec['checks'][0]['disabled'] = {'values':['2']}
            else:
                spec['checks'][0]['probe']['key'] = 'kernel.abc/../../etc/passwd'
            with self.subTest(change=change), mock.patch('cme_guard.structured_verification.read_sysctl') as read:
                self.assertEqual(structured_verification.readiness(spec)[0], 'needs_review')
                self.assertEqual(structured_verification.evaluate(spec, FEDORA)['state'], 'unknown')
                read.assert_not_called()

    def test_structured_lockdown_modes_and_mount_scope(self):
        doc = json.loads((ROOT / 'data/entries/CME-109.json').read_text())
        specs = {m['id']: m['verification'] for m in doc['known_mitigations']}
        with mock.patch('cme_guard.structured_verification.read_lockdown', return_value=('integrity', None, '/sys/kernel/security/lockdown')):
            self.assertEqual(structured_verification.evaluate(specs['grub-lockdown-integrity'], FEDORA)['state'], 'enabled')
            self.assertEqual(structured_verification.evaluate(specs['grub-lockdown-confidentiality'], FEDORA)['state'], 'partial')
        doc = json.loads((ROOT / 'data/entries/CME-502.json').read_text())
        spec = doc['known_mitigations'][0]['verification']
        with mock.patch('cme_guard.structured_verification.read_mount_flags', side_effect=[('enabled', None, '/tmp'), ('disabled', None, '/dev/shm')]):
            self.assertEqual(structured_verification.evaluate(spec, FEDORA)['state'], 'partial')

    def test_secure_boot_enabled_is_only_partial_without_mok_evidence(self):
        doc = json.loads((ROOT / 'data/entries/CME-111.json').read_text())
        spec = doc['known_mitigations'][0]['verification']
        with mock.patch('cme_guard.structured_verification.read_secure_boot', return_value=('enabled', None, 'mokutil --sb-state')):
            self.assertEqual(structured_verification.evaluate(spec, FEDORA)['state'], 'partial')
        with mock.patch('cme_guard.structured_verification.read_secure_boot', return_value=(None, 'not available', 'mokutil --sb-state')):
            self.assertEqual(structured_verification.evaluate(spec, FEDORA)['state'], 'unknown')

    def test_mount_path_traversal_and_unknown_probe_never_execute(self):
        doc = json.loads((ROOT / 'data/entries/CME-502.json').read_text())
        spec = copy.deepcopy(doc['known_mitigations'][0]['verification'])
        spec['checks'][0]['probe']['path'] = '/tmp/../../etc'
        with mock.patch('cme_guard.structured_verification.read_mount_flags') as probe:
            self.assertEqual(structured_verification.evaluate(spec, FEDORA)['state'], 'unknown')
            probe.assert_not_called()

    def test_no_per_cme_hardcoding_needed_for_new_sysctl_rule(self):
        spec = copy.deepcopy(self.spec)
        spec['checks'][0]['probe']['key'] = 'kernel.future_flag'
        spec['checks'][0]['id'] = 'future-flag'
        with mock.patch('cme_guard.structured_verification.read_sysctl', return_value=('2', None)) as read:
            self.assertEqual(structured_verification.evaluate(spec, FEDORA)['state'], 'enabled')
            read.assert_called_once_with('kernel.future_flag')
