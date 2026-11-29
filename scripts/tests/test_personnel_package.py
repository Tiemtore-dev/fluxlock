import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / 'personnel-package.py'
spec = importlib.util.spec_from_file_location('personnel_package', source)
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class PersonnelPackage(unittest.TestCase):
    def binary(self, path, target='aarch64-apple-darwin'):
        # Header fixtures exercise rejection/selection only; never executed.
        if target.endswith('apple-darwin'):
            cpu = 0x100000c if target.startswith('aarch64') else 0x1000007
            data = b'\xcf\xfa\xed\xfe' + struct.pack('<I', cpu) + bytes(56)
        elif 'windows' in target:
            data = bytearray(70)
            data[:2] = b'MZ'
            struct.pack_into('<I', data, 60, 64)
            data[64:] = b'PE\0\0\x64\x86'
        else:
            data = bytearray(64)
            data[:6] = b'\x7fELF\x02\x01'
            struct.pack_into('<H', data, 18, 62)
        path.write_bytes(data)
        return path

    def prepared(self, root):
        cli = self.binary(root / 'source-cli')
        args = argparse.Namespace(target='aarch64-apple-darwin',
                                  output=root / 'stage', test_build=True)
        with patch.object(package, 'version', return_value='2.5.0'):
            package.prepare(args)
        installed = root / 'securevault-cli'
        installed.write_bytes(cli.read_bytes())
        return argparse.Namespace(prepared=args.output / 'prepared.json', cli=installed,
                                  compiled_cli=cli,
                                  gui=self.binary(root / 'FluXlock'), execute=False,
                                  output=root / 'verification.json')

    def test_supported_headers_and_invalid_or_truncated_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'executable'
            for target in package.TARGETS:
                self.assertEqual(package.binary_target(self.binary(path, target)), target)
            for data in (b'', b'\xcf\xfa\xed\xfe', b'#!/bin/sh\n', b'MZ' + bytes(62)):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    package.binary_target(path)

    def test_foreign_architecture_rejected_before_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = self.prepared(root)
            self.binary(args.cli, 'x86_64-pc-windows-msvc')
            with patch.object(package, 'version', return_value='2.5.0'), self.assertRaises(ValueError):
                package.verify(args)
            self.assertFalse(args.output.exists())

    def test_existing_directory_and_executable_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = self.prepared(root)
            with patch.object(package, 'version', return_value='2.5.0'), self.assertRaises(FileExistsError):
                package.prepare(argparse.Namespace(output=root / 'stage',
                                                  target='aarch64-apple-darwin', test_build=True))
            if hasattr(Path, 'symlink_to'):
                alias = root / 'alias'
                try:
                    alias.symlink_to(args.cli)
                except OSError:
                    self.skipTest('This test user cannot create filesystem symlinks')
                with self.assertRaises(ValueError):
                    package.binary_target(alias)

    def test_installed_cli_identity_version_and_config_are_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = self.prepared(root)
            with patch.object(package, 'version', return_value='2.5.0'):
                package.verify(args)
            self.assertFalse(json.loads(args.output.read_text())['native_execution'])
            args.output.unlink()
            args.cli.write_bytes(args.cli.read_bytes() + b'altered')
            with patch.object(package, 'version', return_value='2.5.0'), self.assertRaises(ValueError):
                package.verify(args)
            args.cli.write_bytes((root / 'source-cli').read_bytes())
            with patch.object(package, 'version', return_value='2.5.1'), self.assertRaises(ValueError):
                package.verify(args)
            (root / 'stage/tauri.personnel.json').write_text('{}')
            with patch.object(package, 'version', return_value='2.5.0'), self.assertRaises(ValueError):
                package.verify(args)

    def test_cross_build_is_never_reported_as_native_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.prepared(Path(directory))
            args.execute = True
            with patch.object(package, 'version', return_value='2.5.0'), \
                 patch.object(package.platform, 'system', return_value='Linux'), \
                 patch.object(package.subprocess, 'run') as execute, self.assertRaises(ValueError):
                package.verify(args)
            execute.assert_not_called()
