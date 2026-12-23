import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec = importlib.util.spec_from_file_location('rclone_bundle', Path(__file__).resolve().parents[1] / 'rclone-bundle.py')
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)

class RcloneBundle(unittest.TestCase):
    def test_verified_archive_only_extracts_expected_executable(self):
        target = 'aarch64-apple-darwin'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'fixture.zip'
            with zipfile.ZipFile(archive, 'w') as package:
                package.writestr(f'rclone-v{bundle.VERSION}-osx-arm64/rclone', b'fixture')
                package.writestr('../unexpected', b'ignored')
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            with patch.dict(bundle.ARTIFACTS, {target: ('osx-arm64', checksum)}):
                base = bundle.prepare(target, root, lambda _: target, archive)
                self.assertEqual(Path(base + '-' + target).read_bytes(), b'fixture')
                self.assertFalse((root.parent / 'unexpected').exists())
                archive.write_bytes(b'tampered')
                with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                    bundle.prepare(target, root, lambda _: target, archive)
