"""The site build must not delete unrelated files under docs/."""
from pathlib import Path
import tempfile
import contextlib
import io
import unittest
from unittest.mock import patch

import build_site


class SitePreservationTests(unittest.TestCase):
    def test_builder_preserves_non_generated_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'docs'
            (output / 'user-notes').mkdir(parents=True)
            (output / 'entries').mkdir()
            (output / 'api').mkdir()
            files = [output / 'user-notes' / 'design.md', output / 'entries' / 'handwritten.txt',
                     output / 'api' / 'custom.json']
            for file in files:
                file.write_text('keep this user content')
            stale = output / 'entries/CME-9999.html'
            stale.write_text('preserve stale page for review')
            messages = io.StringIO()
            with patch.object(build_site, 'OUTPUT_DIR', output), contextlib.redirect_stdout(messages):
                build_site.main()
            self.assertEqual(stale.read_text(), 'preserve stale page for review')
            self.assertIn('CME-9999', messages.getvalue())
            for file in files:
                self.assertEqual(file.read_text(), 'keep this user content')
            self.assertTrue((output / 'api/entries.json').exists())
