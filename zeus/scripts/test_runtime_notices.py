import tempfile
import unittest
from pathlib import Path

from runtime_notices import MUSL_COPYRIGHT, musl_copyright


class RuntimeNoticesTest(unittest.TestCase):
    def test_vendored_notices(self):
        for version in MUSL_COPYRIGHT:
            with self.subTest(version=version):
                self.assertIn(b'Permission is hereby granted', musl_copyright(version))

    def test_unknown_version_fails(self):
        with self.assertRaisesRegex(ValueError, 'Missing pinned'):
            musl_copyright('0.0.0')

    def test_rejects_modified_notice(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / 'musl-1.2.6.txt').write_text('Permission is hereby granted')
            with self.assertRaisesRegex(ValueError, 'hash mismatch'):
                musl_copyright('1.2.6', directory)


if __name__ == '__main__':
    unittest.main()
