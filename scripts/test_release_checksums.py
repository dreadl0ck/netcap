import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import release_checksums as checksums


class ReleaseChecksumsTest(unittest.TestCase):
    def test_resume_replaces_stale_hash_and_verifies_published_bytes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "netcap-linux.tar.gz"
            bundle = root / "sources.tar.gz"
            target = root / "checksums.txt"
            archive.write_bytes(b"first build")
            bundle.write_bytes(b"source bundle")
            checksums.write(target, [archive, bundle])
            archive.write_bytes(b"resumed build")
            checksums.write(target, [archive, bundle])
            assets = [{"name": p.name, "digest": "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()}
                      for p in (archive, bundle, target)]
            checksums.verify(target, assets)
            with self.assertRaisesRegex(ValueError, "missing published assets"):
                checksums.verify(target, assets[1:])
            assets[0]["digest"] = "sha256:" + hashlib.sha256(b"first build").hexdigest()
            with self.assertRaisesRegex(ValueError, "mismatched published asset"):
                checksums.verify(target, assets)

    def test_rejects_duplicate_and_qualified_names(self):
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "checksums.txt"
            digest = "0" * 64
            for content in (f"{digest}  file\n{digest}  file\n", f"{digest}  dist-linux/file\n"):
                target.write_text(content)
                with self.assertRaisesRegex(ValueError, "checksum entry"):
                    checksums.read(target)
