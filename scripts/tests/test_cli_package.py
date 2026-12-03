import argparse
import importlib.util
import os
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parents[1]

install_spec = importlib.util.spec_from_file_location('install_cli', SCRIPTS_DIR / 'install-cli.py')
install_cli = importlib.util.module_from_spec(install_spec)
install_spec.loader.exec_module(install_cli)

package_spec = importlib.util.spec_from_file_location(
    'package_cli_release', SCRIPTS_DIR / 'package-cli-release.py'
)
package_cli = importlib.util.module_from_spec(package_spec)
package_spec.loader.exec_module(package_cli)


class StandaloneCliPackageTests(unittest.TestCase):
    def make_binary(self, path: Path, target: str = 'aarch64-apple-darwin') -> Path:
        if target.endswith('apple-darwin'):
            cpu = 0x0100000C if target.startswith('aarch64') else 0x01000007
            payload = b'\xcf\xfa\xed\xfe' + struct.pack('<I', cpu) + bytes(56)
        elif 'windows' in target:
            buf = bytearray(70)
            buf[:2] = b'MZ'
            struct.pack_into('<I', buf, 60, 64)
            buf[64:] = b'PE\0\0\x64\x86'
            payload = bytes(buf)
        else:
            buf = bytearray(64)
            buf[:6] = b'\x7fELF\x02\x01'
            struct.pack_into('<H', buf, 18, 62)
            payload = bytes(buf)
        path.write_bytes(payload)
        if os.name != 'nt':
            path.chmod(0o755)
        return path

    def test_dry_run_install_replace_and_uninstall_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.make_binary(root / install_cli.cli_binary_name())
            bin_dir = root / 'bin'

            # Dry-run must not create destination
            dry_args = argparse.Namespace(
                binary=source,
                bin_dir=bin_dir,
                install=False,
                replace=False,
                uninstall=False,
                completions=None,
                no_verify=True,
            )
            self.assertEqual(install_cli.run_install(dry_args), 0)
            self.assertFalse((bin_dir / install_cli.cli_binary_name()).exists())

            # Real install writes verified executable atomically
            install_args = argparse.Namespace(**{**vars(dry_args), 'install': True})
            self.assertEqual(install_cli.run_install(install_args), 0)
            installed = bin_dir / install_cli.cli_binary_name()
            alias = bin_dir / install_cli.cli_alias_name()
            self.assertTrue(installed.is_file())
            self.assertEqual(installed.read_bytes(), source.read_bytes())
            self.assertEqual(alias.read_bytes(), source.read_bytes())

            # Foreign binary at destination is protected unless --replace is passed
            installed.write_bytes(b'different binary payload')
            with self.assertRaises(ValueError):
                install_cli.run_install(install_args)
            replace_args = argparse.Namespace(**{**vars(install_args), 'replace': True})
            self.assertEqual(install_cli.run_install(replace_args), 0)
            self.assertEqual(installed.read_bytes(), source.read_bytes())

            # Clean uninstall
            uninstall_args = argparse.Namespace(
                **{**vars(dry_args), 'uninstall': True}
            )
            self.assertEqual(install_cli.run_install(uninstall_args), 0)
            self.assertFalse(installed.exists())
            self.assertFalse(alias.exists())

    def test_foreign_alias_is_protected_before_primary_publication_or_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.make_binary(root / install_cli.cli_binary_name())
            bin_dir = root / 'bin'
            bin_dir.mkdir(mode=0o700)
            alias = bin_dir / install_cli.cli_alias_name()
            alias.write_bytes(b'other application')
            args = argparse.Namespace(binary=source, bin_dir=bin_dir, install=True,
                                      replace=False, uninstall=False, completions=None, no_verify=True)
            with self.assertRaises(ValueError):
                install_cli.run_install(args)
            primary = bin_dir / install_cli.cli_binary_name()
            self.assertFalse(primary.exists())
            self.assertEqual(alias.read_bytes(), b'other application')
            args.replace = True
            install_cli.run_install(args)
            alias.write_bytes(b'other application')
            args.uninstall = True
            with self.assertRaises(ValueError):
                install_cli.run_install(args)
            self.assertEqual(primary.read_bytes(), source.read_bytes())
            self.assertEqual(alias.read_bytes(), b'other application')

    def test_symlink_source_and_world_writable_directory_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.make_binary(root / install_cli.cli_binary_name())
            if hasattr(Path, 'symlink_to'):
                link = root / ('alias-' + install_cli.cli_binary_name())
                try:
                    link.symlink_to(source)
                except OSError:
                    link = None
                if link is not None:
                    with self.assertRaises(ValueError):
                        install_cli.binary_target(link)

            if os.name != 'nt':
                unsafe_dir = root / 'unsafe-bin'
                unsafe_dir.mkdir(mode=0o777)
                unsafe_dir.chmod(0o777)
                args = argparse.Namespace(
                    binary=source,
                    bin_dir=unsafe_dir,
                    install=True,
                    replace=False,
                    uninstall=False,
                    completions=None,
                    no_verify=True,
                )
                with self.assertRaises(ValueError):
                    install_cli.run_install(args)

    def test_package_cli_release_builds_valid_archive_for_each_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out_dir = root / 'out'
            for target in package_cli.TARGETS:
                binary_name = 'fluxlock.exe' if 'windows' in target else 'fluxlock'
                src = self.make_binary(root / f'{target}-{binary_name}', target=target)
                archive_path = package_cli.package_cli(target, out_dir, binary_override=src)
                self.assertTrue(archive_path.is_file())
                with zipfile.ZipFile(archive_path) as zf:
                    self.assertIsNone(zf.testzip())
                    names = set(zf.namelist())
                    self.assertEqual(names, {binary_name, 'install-cli.py', 'INSTALLATION.md'})
                    info = zf.getinfo(binary_name)
                    self.assertEqual((info.external_attr >> 16) & 0o777, 0o755)
                    self.assertEqual(zf.read(binary_name), src.read_bytes())

                # Wrong architecture binary must be rejected
                wrong = 'x86_64-unknown-linux-gnu' if target != 'x86_64-unknown-linux-gnu' else 'aarch64-apple-darwin'
                bad_src = self.make_binary(root / f'bad-{target}', target=wrong)
                with self.assertRaises(ValueError):
                    package_cli.package_cli(target, out_dir, binary_override=bad_src)


if __name__ == '__main__':
    unittest.main()
