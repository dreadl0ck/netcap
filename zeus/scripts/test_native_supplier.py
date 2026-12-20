import hashlib
import json
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from native_supplier import SDK_SEARCH_PATHS, UBUNTU_LIBRARIES, libtrace_evidence, pinned_sdk_copies, sdk_evidence, supplier_recipe, yara_evidence


class YaraSupplierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'scripts').mkdir()
        self.pins = 'YARA_X_VERSION=1.22.0\nYARA_X_SHA256=' + 'a' * 64 + '\nYARA_X_RUST_VERSION=1.95.0\n'
        (self.root / 'scripts/yara-x.env').write_text(self.pins)
        self.library = self.root / 'libyara_x_capi.so'
        self.library.write_bytes(b'qualified supplier library')
        self.digest = hashlib.sha256(self.library.read_bytes()).hexdigest()
        self.output = self.digest + '  /usr/local/lib/libyara_x_capi.so\n1.22.0\n' + self.pins
        for recipe in ('build-yara-x.sh', 'install-yara-rust.sh'):
            (self.root / 'scripts' / recipe).write_bytes(recipe.encode())
            self.output += hashlib.sha256(recipe.encode()).hexdigest() + '  /opt/netcap-native/' + recipe + '\n'

    def evidence(self, output=None):
        with patch('native_supplier.subprocess.check_output', return_value=output or self.output):
            return yara_evidence('qualified@sha256:' + 'b' * 64, self.library, self.root)

    def test_matching_library_pins_and_recipes_provide_source_evidence(self):
        result = self.evidence()
        self.assertFalse(result['requiresSupplierEvidence'])
        self.assertEqual(result['supplierLibrarySHA256'], self.digest)
        self.assertEqual(result['sourceSHA256'], 'a' * 64)

    def test_changed_library_fails(self):
        self.library.write_bytes(b'not the supplier library')
        with self.assertRaisesRegex(ValueError, 'bytes differ'):
            self.evidence()

    def test_wrong_version_pin_or_recipe_fails(self):
        for output in (self.output.replace('1.22.0', '1.21.0', 1), self.output.replace('a' * 64, 'c' * 64),
                       self.output.replace('/opt/netcap-native/build-yara-x.sh', '/different-recipe')):
            with self.subTest(output=output), self.assertRaises(ValueError):
                self.evidence(output)


class LibtraceSupplierTests(unittest.TestCase):
    def test_matching_bytes_require_exact_recipe_source_hash_and_version(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, (repo, argument, version, source_hash) in UBUNTU_LIBRARIES.items():
                library = Path(directory) / name
                library.write_bytes(b'qualified library')
                digest = hashlib.sha256(library.read_bytes()).hexdigest()
                history = argument + '=' + version + ' https://github.com/' + repo + '/archive/refs/tags/${' + argument + '}.tar.gz ' + source_hash
                with patch('native_supplier.subprocess.check_output', return_value=digest + '  /usr/local/lib/' + name):
                    self.assertFalse(libtrace_evidence('qualified-image', library, history)['requiresSupplierEvidence'])
                    for bad in (history.replace(version, '0.0.0'), history.replace(source_hash, '0' * 64), history.replace(repo, 'wrong/repo')):
                        with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'build history'):
                            libtrace_evidence('qualified-image', library, bad)
                    library.write_bytes(b'changed bytes')
                    with self.assertRaisesRegex(ValueError, 'bytes differ'):
                        libtrace_evidence('qualified-image', library, history)


LPI = 'example/sdk:lpi@sha256:' + '1' * 64
NDPI = 'example/sdk:ndpi@sha256:' + '2' * 64
SUPPLIER = 'example/builder:dpi@sha256:' + '3' * 64
RECIPE = f"""FROM {NDPI} AS ndpi_sdk
FROM --platform=$TARGETPLATFORM {LPI} AS lpi_sdk
FROM example/unpinned:latest AS loose
FROM alpine AS base
COPY --from=lpi_sdk /usr/local/ /usr/local/
COPY --from=ndpi_sdk /usr/ /usr/
COPY --from=loose /usr/local/lib/libloose.so.1 /usr/local/lib/libloose.so.1
"""


class SdkSupplierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.files = {
            (LPI, '/usr/local/lib/libprotoident.so.2'): b'lpi',
            (NDPI, '/usr/lib/libndpi.so.4'): b'ndpi',
            (SUPPLIER, '/usr/local/lib/libprotoident.so.2'): b'lpi',
            (SUPPLIER, '/usr/lib/libndpi.so.4'): b'ndpi',
            (SUPPLIER, '/usr/local/lib/libloose.so.1'): b'loose',
            ('example/unpinned:latest', '/usr/local/lib/libloose.so.1'): b'loose',
        }

    def library(self, name, data):
        path = Path(self.temp.name) / name
        path.write_bytes(data)
        return path

    def evidence(self, name, data, recipe=RECIPE):
        return sdk_evidence(SUPPLIER, self.library(name, data), recipe, read=lambda image, path: self.files.get((image, path)))

    def test_only_digest_pinned_stages_are_origins(self):
        self.assertEqual(pinned_sdk_copies(RECIPE), [(LPI, '/usr/local/', '/usr/local/'), (NDPI, '/usr/', '/usr/')])

    def test_library_matching_its_pinned_sdk_is_accepted(self):
        for name, data, image in (('libprotoident.so.2', b'lpi', LPI), ('libndpi.so.4', b'ndpi', NDPI)):
            with self.subTest(name=name):
                result = self.evidence(name, data)
                self.assertEqual(result['sdkImage'], image)
                self.assertEqual(result['supplierLibrarySHA256'], hashlib.sha256(data).hexdigest())

    def test_changed_bytes_fail(self):
        with self.assertRaisesRegex(ValueError, 'differ from pinned SDK'):
            self.evidence('libprotoident.so.2', b'tampered')
        self.files[(SUPPLIER, '/usr/local/lib/libprotoident.so.2')] = b'other'
        with self.assertRaisesRegex(ValueError, 'supplier .* differs'):
            self.evidence('libprotoident.so.2', b'lpi')

    def test_library_without_pinned_origin_fails(self):
        for name, data in (('libtrace.so.7', b'trace'), ('libloose.so.1', b'loose')):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'no digest-pinned SDK origin'):
                self.evidence(name, data)

    def test_recipe_without_pinned_sdk_defers_to_history(self):
        self.assertIsNone(self.evidence('libprotoident.so.2', b'lpi', 'FROM alpine AS base\n'))

    def test_release_builders_resolve_their_pinned_recipe(self):
        root = Path(__file__).resolve().parents[2]
        lock = json.loads((root / 'docker/builders/images.lock.json').read_text())
        if subprocess.run(['git', '-C', str(root), 'cat-file', '-e', lock['recipe_revision'] + '^{commit}'], capture_output=True).returncode:
            self.skipTest('recipe revision is not in this (shallow) checkout')
        for variant in ('alpine-dpi', 'ubuntu-dpi'):
            with self.subTest(variant=variant):
                copies = pinned_sdk_copies(supplier_recipe(lock['images'][variant], root))
                self.assertEqual(len(copies), 2)
        self.assertIsNone(supplier_recipe(SUPPLIER, root))

    def test_current_builder_recipes_copy_dpi_libraries_from_pinned_sdks(self):
        root = Path(__file__).resolve().parents[2]
        for variant in ('alpine-dpi', 'ubuntu-dpi'):
            recipe = (root / f'docker/builders/{variant}-builder.Dockerfile').read_text()
            destinations = [destination for _, _, destination in pinned_sdk_copies(recipe)]
            for directory in SDK_SEARCH_PATHS:
                with self.subTest(variant=variant, directory=directory):
                    self.assertTrue(any(directory.startswith(d) for d in destinations),
                                    'builder no longer copies DPI libraries from a digest-pinned SDK; update audit-linux-runtime.py in the same change')


if __name__ == '__main__':
    unittest.main()
