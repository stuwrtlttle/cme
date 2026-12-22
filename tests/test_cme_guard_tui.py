"""Read-only terminal browser behavior and CLI smoke tests."""
import copy
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from cme_guard import core, platform_inventory, rules, tui

ROOT = Path(__file__).resolve().parents[1]
ENV = {"system": "linux", "distribution": "fedora", "version": "45",
       "verification_platforms": ["linux"], "architecture": "x86_64"}


def wait(browser):
    end = time.monotonic() + 5
    while browser.busy and time.monotonic() < end:
        browser.poll()
        time.sleep(.005)
    if browser.busy:
        raise AssertionError("background operation timed out")


class BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = rules.compile_rules(str(ROOT / "data/entries"), ENV)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'rules.json'
        rules.save_rules(copy.deepcopy(self.document), self.path)
        self.browser = tui.Browser(str(ROOT / 'data/entries'), self.path, ENV)

    def test_compact_navigation_and_details(self):
        b = self.browser
        rows = b.rows()
        self.assertTrue(rows)
        self.assertTrue(all(control['known_mitigations'] and item is None for control, item in rows))
        control = b.selected()[0]
        b.toggle()
        self.assertEqual(b.rows()[1][0], control)
        self.assertIsNotNone(b.rows()[1][1])
        b.move(1)
        b.toggle()
        self.assertTrue(b.details)
        text = '\n'.join(tui.detail_lines(*b.selected()))
        self.assertIn('NOT CHECKED', text)
        self.assertIn('never run by Guard', text)
        self.assertIn('Source entry SHA-256', text)
        b.details = False
        b.move(-1)
        b.toggle()
        self.assertEqual(len(b.rows()), len(rows))
        b.show_all = True
        self.assertGreater(len(b.rows()), len(rows))

    def test_check_all_evaluates_hidden_mitigations_and_does_not_save(self):
        b = self.browser
        before = self.path.read_bytes()
        count = sum(len(c['known_mitigations']) for c in b.document['controls'])
        fake = {'state': 'disabled', 'reason': 'fixture', 'evidence': [], 'checked_at': 'now'}
        with mock.patch('cme_guard.tui.structured_verification.evaluate', return_value=fake) as evaluate:
            b.start('check')
            wait(b)
        self.assertEqual(evaluate.call_count, count)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertIn(f'{count} disabled', b.message)
        self.assertTrue(all(m['status_check']['state'] == 'disabled' for c in b.document['controls'] for m in c['known_mitigations']))
        self.assertIn('fixture', '\n'.join(tui.detail_lines(*next((c, c['known_mitigations'][0]) for c in b.document['controls'] if c['known_mitigations']))))

    def test_sync_resets_status_and_failed_sync_preserves_rules(self):
        b = self.browser
        original = self.path.read_bytes()
        b.source = str(self.path.parent / 'missing')
        b.start('sync')
        wait(b)
        self.assertIn('failed', b.message)
        self.assertEqual(original, self.path.read_bytes())
        b.source = str(ROOT / 'data/entries')
        b.start('sync')
        wait(b)
        self.assertIn('complete', b.message)
        self.assertEqual(rules.load_rules(self.path, ENV)['artifact_type'], 'cme_guard_rules')
        self.assertNotIn('status_check', next(m for c in b.document['controls'] for m in c['known_mitigations']))

    def test_missing_rules_can_recover_via_sync(self):
        b = tui.Browser(str(ROOT / 'data/entries'), self.path.parent / 'new.json', ENV)
        self.assertIn('Press s', b.message)
        b.start('check')
        self.assertIsNone(b.busy)
        b.start('sync')
        wait(b)
        self.assertTrue(b.rows())

    def test_worker_failure_and_overlapping_operation(self):
        b = self.browser
        b.busy = 'sync'
        b.start('check')
        self.assertIn('already in progress', b.message)
        b.busy = None
        with mock.patch('cme_guard.tui.structured_verification.evaluate', side_effect=RuntimeError('failed probe')):
            b.start('check')
            wait(b)
        self.assertIn('failed probe', b.message)
        self.assertNotIn('status_check', next(m for c in b.document['controls'] for m in c['known_mitigations']))

    def test_untrusted_terminal_controls_are_removed(self):
        self.assertEqual(tui.safe('name\x1b[2J\nline\ttext'), 'name [2J line text')

    def test_small_screen_and_scroll(self):
        import curses
        screen = mock.Mock()
        screen.getmaxyx.return_value = (3, 20)
        tui.draw(screen, self.browser, curses)
        self.assertIn('Terminal too small', screen.addnstr.call_args.args[2])
        screen.getmaxyx.return_value = (8, 40)
        b = self.browser
        b.move(10)
        tui.draw(screen, b, curses)
        self.assertGreater(b.offset, 0)
        b.details = True
        b.detail_offset = 100000
        tui.draw(screen, b, curses)
        self.assertLess(b.detail_offset, 100000)

    def test_tui_requires_terminal(self):
        proc = subprocess.run([sys.executable, '-m', 'cme_guard', 'tui'], cwd=ROOT,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn('requires a terminal', proc.stderr)
        self.assertNotIn('Traceback', proc.stderr)

    @unittest.skipUnless(os.name == 'posix', 'requires a PTY')
    def test_real_curses_pty(self):
        import fcntl
        import pty
        import struct
        import termios
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 100, 0, 0))
        # The fixture rules are Fedora data; only adapt the artifact environment for
        # this UI smoke test. No status probes are run against this synthetic data.
        document = copy.deepcopy(self.document)
        document['environment'] = platform_inventory.detect_environment()
        rules.save_rules(document, self.path)
        env = {**os.environ, 'TERM': 'xterm-256color'}
        proc = subprocess.Popen([sys.executable, '-m', 'cme_guard', 'tui', '--state', str(self.path)],
                                stdin=slave, stdout=slave, stderr=slave, cwd=ROOT, env=env)
        def cleanup_process():
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.addCleanup(cleanup_process)
        output = b''
        deadline = time.monotonic() + 5
        while b'CME Guard' not in output and time.monotonic() < deadline:
            if select.select([master], [], [], .2)[0]:
                output += os.read(master, 65536)
        self.assertIn(b'CME Guard', output)
        def send_and_drain(keys):
            os.write(master, keys)
            captured = b''
            end = time.monotonic() + .3
            while time.monotonic() < end:
                if select.select([master], [], [], .05)[0]:
                    try:
                        captured += os.read(master, 65536)
                    except OSError:  # PTY closed by exiting process
                        break
            return captured
        expanded = send_and_drain(b'\n')  # expand first control
        self.assertIn(b'NOT CHECKED', expanded)
        checked = send_and_drain(b'c')
        deadline = time.monotonic() + 20
        while b'Status check complete' not in checked and time.monotonic() < deadline:
            if select.select([master], [], [], .2)[0]:
                checked += os.read(master, 65536)
        self.assertIn(b'Status check complete', checked)
        details = send_and_drain(b'j\n')  # open first mitigation
        self.assertIn(b'Known mitigation:', details)
        send_and_drain(b'bq')
        self.assertEqual(proc.wait(timeout=5), 0)


if __name__ == '__main__':
    unittest.main()
