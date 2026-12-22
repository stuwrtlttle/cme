"""Fedora advisory leads and their relation to generated rules."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from cme_guard import core, rules, tui, vulnerabilities

ROOT = Path(__file__).resolve().parents[1]
ENV = {"system": "linux", "distribution": "fedora", "version": "45",
       "verification_platforms": ["linux"], "architecture": "x86_64"}
PACKAGES = [{"name": "widget", "epoch": "0", "version": "1", "release": "1.fc45", "arch": "x86_64"},
            {"name": "widget-libs", "epoch": "0", "version": "1", "release": "1.fc45", "arch": "noarch"}]
LISTING = [{"name": "FEDORA-2026-123", "type": "security", "nevra": "widget-0:2-1.fc45.x86_64"},
           {"name": "FEDORA-2026-123", "type": "security", "nevra": "widget-libs-2-1.fc45.noarch"},
           {"name": "FEDORA-2026-otherarch", "type": "security", "nevra": "widget-2-1.fc45.aarch64"},
           {"name": "FEDORA-2026-bug", "type": "bugfix", "nevra": "widget-2-1.fc45.x86_64"}]
DETAILS = [{"Name": "FEDORA-2026-123", "Severity": "Important", "Type": "security",
            "Description": "Security update fixes CVE-2024-21626 and mentions CVE-2024-9999 elsewhere.",
            "references": [{"Type": "cve", "Id": "CVE-2024-21626", "Title": "CVE-2024-21626"}]}]


class AdvisoryTests(unittest.TestCase):
    def report(self):
        return vulnerabilities.build_report(ENV, PACKAGES, LISTING, DETAILS, 'fixture (simulated)')

    def test_matches_installed_names_arch_and_deduplicates_cves(self):
        report = self.report()
        self.assertEqual(report['package_count'], 2)
        self.assertEqual(report['advisory_count'], 1)
        self.assertEqual(len(report['cves']), 2)
        row = report['cves'][0]
        self.assertEqual(row['cve'], 'CVE-2024-21626')
        self.assertEqual(row['confidence'], 'structured_reference')
        self.assertEqual(len(row['advisories'][0]['update_packages']), 2)
        self.assertEqual(row['applicability'], 'unknown')
        self.assertEqual(row['fix_status'], 'unknown')
        self.assertEqual(report['cves'][1]['confidence'], 'text_lead')
        self.assertIn('not an exhaustive', report['scope'])

    def test_no_cve_and_missing_advisory_details_are_reported(self):
        details = [{"Name": "FEDORA-2026-123", "Severity": "Low", "references": []}]
        report = vulnerabilities.build_report(ENV, PACKAGES, LISTING, details)
        self.assertEqual(report['advisories_without_cve'], 1)
        self.assertFalse(report['cves'])
        self.assertIn('does not mean', vulnerabilities.render(report))
        report = vulnerabilities.build_report(ENV, PACKAGES, LISTING, [])
        self.assertEqual(report['advisories_missing_details'], ['FEDORA-2026-123'])
        self.assertIn('missing details: 1', vulnerabilities.render(report))

    def test_inventory_parser_and_invalid_json_fail_closed(self):
        parsed = vulnerabilities.package_inventory('widget\t0\t1\t1.fc45\tx86_64\n')
        self.assertEqual(parsed[0]['name'], 'widget')
        for raw in ('', 'bad input\n'):
            with self.assertRaises(core.GuardError):
                vulnerabilities.package_inventory(raw)
        for raw in ('broken', '{}'):
            with self.assertRaises(core.GuardError):
                vulnerabilities._json_list(raw, 'test')

    def test_scan_fixed_commands_and_unsupported_os(self):
        with self.assertRaisesRegex(core.GuardError, 'Fedora'):
            vulnerabilities.scan({**ENV, 'distribution': 'rhel'})
        rpm = 'widget\t0\t1\t1.fc45\tx86_64\nwidget-libs\t0\t1\t1.fc45\tnoarch\n'
        with mock.patch('cme_guard.vulnerabilities._run', side_effect=[rpm, json.dumps(LISTING), json.dumps(DETAILS)]) as call:
            report = vulnerabilities.scan(ENV)
        self.assertEqual(len(report['cves']), 2)
        commands = [args.args[0] for args in call.call_args_list]
        self.assertTrue(all(isinstance(cmd, list) for cmd in commands))
        self.assertIn('--setopt=*.skip_if_unavailable=0', commands[1])
        self.assertEqual(commands[1][0], '/usr/bin/dnf5')

    def test_cve_links_join_generated_rules_not_old_catalog(self):
        document = rules.compile_rules(str(ROOT / 'data/entries'), ENV)
        self.assertTrue(any(c['weakness_links'] for c in document['controls']))
        record = json.loads((ROOT / 'cme_guard/fixtures/cve-2024-21626.json').read_text())
        with mock.patch('cme_guard.vulnerabilities.structured_verification.evaluate',
                        return_value={'state': 'unknown', 'reason': 'fixture'}):
            leads = vulnerabilities.mitigation_leads('CVE-2024-21626', document, ENV, record)
        self.assertTrue(leads)
        self.assertTrue(all(lead['applicability'] == 'unknown' and 'not establish' in lead['effect'] for lead in leads))
        self.assertTrue(all(lead['weaknesses'] for lead in leads))
        with self.assertRaises(core.GuardError):
            vulnerabilities.mitigation_leads('CVE-2024-99999', document, ENV, record)

    def test_published_base_score_is_context_not_projected_risk(self):
        record = json.loads((ROOT / 'cme_guard/fixtures/cve-2024-21626.json').read_text())
        record['containers']['cna']['metrics'] = [
            {'cvssV3_1': {'version': '3.1', 'baseScore': 8.8,
                          'vectorString': 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H'}}]
        document = rules.compile_rules(str(ROOT / 'data/entries'), ENV)
        with mock.patch('cme_guard.vulnerabilities.discovery.get_record', return_value=(record, 'fixture')), \
             mock.patch('cme_guard.vulnerabilities.structured_verification.evaluate',
                        return_value={'state': 'unknown', 'reason': 'fixture'}):
            report = vulnerabilities.fetch_assessment('CVE-2024-21626', document, ENV)
        self.assertEqual(report['base_cvss'][0]['base_score'], 8.8)
        self.assertEqual(report['current_risk'], 'unknown')
        self.assertEqual(report['projected_risk'], 'unknown')
        self.assertIn('not current or projected risk', report['notice'])

    def test_old_rules_require_sync_before_cve_matching(self):
        document = rules.compile_rules(str(ROOT / 'data/entries'), ENV)
        for control in document['controls']:
            control.pop('weakness_links')
        record = json.loads((ROOT / 'cme_guard/fixtures/cve-2024-21626.json').read_text())
        with self.assertRaisesRegex(core.GuardError, 'sync again'):
            vulnerabilities.mitigation_leads('CVE-2024-21626', document, ENV, record)

    def test_scanner_does_not_run_advisory_or_taxonomy_commands(self):
        malicious = copy.deepcopy(DETAILS)
        malicious[0]['Description'] += ' ; touch /tmp/should-not-run'
        report = vulnerabilities.build_report(ENV, PACKAGES, LISTING, malicious)
        with mock.patch('subprocess.run', side_effect=AssertionError('must not execute data')):
            text = vulnerabilities.render(report)
        self.assertIn('CVE-2024-21626', text)

    def test_tui_scan_and_leads_keep_control_state(self):
        document = rules.compile_rules(str(ROOT / 'data/entries'), ENV)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'rules.json'
            rules.save_rules(document, path)
            b = tui.Browser('local', path, ENV)
            b.view = 'vulnerabilities'
            report = self.report()
            b.messages.put(('scan', report, None))
            b.poll()
            self.assertEqual(b.selected_cve()['cve'], 'CVE-2024-21626')
            self.assertEqual(b.document['artifact_type'], 'cme_guard_rules')
            leads = [{'cme_id': 'CME-101', 'mitigation_id': 'fixture', 'mitigation': 'fixture',
                      'status': {'state': 'unknown', 'reason': 'test'}, 'effect': 'unknown'}]
            assessment = {'mitigation_leads': leads, 'base_cvss': [{'version': '3.1', 'base_score': 8.8, 'provider': 'fixture'}]}
            b.messages.put(('leads', ('CVE-2024-21626', assessment), None))
            b.poll()
            text = '\n'.join(tui.vulnerability_details(b.selected_cve(), b.vulnerability_leads))
            self.assertIn('CME-101/fixture', text)
            self.assertIn('UNKNOWN', text)
            self.assertIn('not effective risk', text)
            b.move(1)
            self.assertEqual(b.selected_cve()['cve'], 'CVE-2024-9999')


if __name__ == '__main__':
    unittest.main()
