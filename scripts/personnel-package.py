#!/usr/bin/env python3
"""Configure the native GUI/CLI bundle, then verify the installed console.

Build helper only: no vault access, signing-key handling, installation or upload.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import struct
import subprocess

ROOT = Path(__file__).resolve().parent.parent
TARGETS = {
    'aarch64-apple-darwin': ('Darwin', 'arm64'),
    'x86_64-apple-darwin': ('Darwin', 'x86_64'),
    'x86_64-pc-windows-msvc': ('Windows', 'x86_64'),
    'x86_64-unknown-linux-gnu': ('Linux', 'x86_64'),
}


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def binary_target(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('An ordinary executable file is required')
    with path.open('rb') as source:
        header = source.read(64)
        if header[:4] == b'\xcf\xfa\xed\xfe' and len(header) >= 8:
            cpu = struct.unpack_from('<I', header, 4)[0]
            return {0x100000c: 'aarch64-apple-darwin',
                    0x1000007: 'x86_64-apple-darwin'}.get(cpu)
        if header[:6] == b'\x7fELF\x02\x01' and len(header) >= 20:
            if struct.unpack_from('<H', header, 18)[0] == 62:
                return 'x86_64-unknown-linux-gnu'
        if header[:2] == b'MZ' and len(header) == 64:
            offset = struct.unpack_from('<I', header, 60)[0]
            if not 64 <= offset <= 1024 * 1024:
                raise ValueError('Invalid PE header offset')
            source.seek(offset)
            pe = source.read(6)
            if pe[:4] == b'PE\0\0' and pe[4:] == b'\x64\x86':
                return 'x86_64-pc-windows-msvc'
    raise ValueError('Unsupported or invalid executable header')


def version():
    spec = importlib.util.spec_from_file_location('release_metadata',
                                                ROOT / 'scripts/release-metadata.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.metadata(ROOT)['version']


def write_new(path, data):
    with path.open('x', encoding='utf-8') as output:
        json.dump(data, output, indent=2, ensure_ascii=False)
        output.write('\n')


def prepare(args):
    if args.target not in TARGETS:
        raise ValueError('Unsupported desktop target')
    application_version = version()
    # Refuse any pre-existing directory/symlink; never replace an arbitrary file.
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    extension = '.exe' if 'windows' in args.target else ''
    # Tauri discovers src/bin/fluxlock.rs and bundles that Cargo binary.
    # An additional externalBin would be a second competing source for it.
    config = {'bundle': {'externalBin': []}}
    if getattr(args, 'rclone', False):
        spec = importlib.util.spec_from_file_location('rclone_bundle', ROOT / 'scripts/rclone-bundle.py')
        rclone_bundle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rclone_bundle)
        config['bundle']['externalBin'].append(rclone_bundle.prepare(
            args.target, output, binary_target, getattr(args, 'rclone_archive', None)))
        config['bundle']['resources'] = {str(ROOT / 'scripts/rclone-COPYING'): 'licenses/rclone-COPYING'}
    if args.test_build:
        config.update(productName='FluXlock Test', identifier='com.fluxlock.app.test')
        config['bundle']['createUpdaterArtifacts'] = False
        config['app'] = {'windows': [{
            'title': 'FluXlock Test', 'width': 1200, 'height': 800,
            'minWidth': 800, 'minHeight': 600, 'useHttpsScheme': True,
        }]}
    write_new(output / 'tauri.personnel.json', config)
    receipt = {'format': 2, 'target': args.target, 'version': application_version,
               'mode': 'test' if args.test_build else 'production-candidate',
               'cli_name': 'fluxlock' + extension,
               'config_sha256': digest(output / 'tauri.personnel.json')}
    write_new(output / 'prepared.json', receipt)
    print(json.dumps(receipt))


def verify(args):
    if args.prepared.is_symlink() or args.prepared.stat().st_size > 64 * 1024:
        raise ValueError('Invalid package preparation receipt')
    receipt = json.loads(args.prepared.read_text(encoding='utf-8'))
    if not isinstance(receipt, dict) or receipt.get('format') != 2 or receipt.get('target') not in TARGETS:
        raise ValueError('Unknown package preparation format or target')
    if receipt['version'] != version():
        raise ValueError('The prepared version no longer matches the source versions')
    if digest(args.prepared.parent / 'tauri.personnel.json') != receipt['config_sha256']:
        raise ValueError('The bundler configuration changed after preparation')
    if args.cli.name != receipt['cli_name']:
        raise ValueError('The installed console must retain its unique CLI name')
    if any(binary_target(path) != receipt['target'] for path in [args.cli, args.compiled_cli, args.gui]):
        raise ValueError('The installed executable architecture is incorrect')
    if digest(args.cli) != digest(args.compiled_cli):
        raise ValueError('The installed CLI differs from the final compiled executable')
    tested = False
    if args.execute:
        machine = {'AMD64': 'x86_64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine())
        if TARGETS[receipt['target']] != (platform.system(), machine):
            raise ValueError('Native execution requires a matching host; cross-build is not execution')
        child = subprocess.run([str(args.cli.absolute()), '--version'], check=True,
                               capture_output=True, text=True, timeout=30)
        if child.stdout.strip() != 'fluxlock ' + receipt['version']:
            raise ValueError('The installed CLI reports an unexpected name/version')
        # This branch exits before GUI startup and never opens a default vault.
        gui = subprocess.run([str(args.gui.absolute()), '--cli', '--version'],
                             capture_output=True, text=True, timeout=30)
        if gui.returncode != 2:
            raise ValueError('The GUI still accepts the removed historical CLI entry')
        tested = True
    result = {'format': 2, 'target': receipt['target'], 'version': receipt['version'],
              'mode': receipt['mode'], 'cli_sha256': digest(args.cli),
              'compiled_cli_sha256': digest(args.compiled_cli),
              'gui_sha256': digest(args.gui), 'native_execution': tested,
              'scope': 'installed executable identity and smoke checks, not full platform qualification'}
    write_new(args.output, result)
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    stage = commands.add_parser('prepare')
    stage.add_argument('--target', required=True, choices=TARGETS)
    stage.add_argument('--output', type=Path, required=True)
    stage.add_argument('--test-build', action='store_true')
    stage.add_argument('--rclone', action='store_true', help='Include the verified native storage transport')
    stage.add_argument('--rclone-archive', type=Path, help='Use a local copy of the pinned official archive')
    check = commands.add_parser('verify')
    check.add_argument('--prepared', type=Path, required=True)
    check.add_argument('--cli', type=Path, required=True)
    check.add_argument('--compiled-cli', type=Path, required=True,
                       help='Final Cargo output after the Tauri build, not a pre-build executable')
    check.add_argument('--gui', type=Path, required=True)
    check.add_argument('--execute', action='store_true')
    check.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        (prepare if args.command == 'prepare' else verify)(args)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
