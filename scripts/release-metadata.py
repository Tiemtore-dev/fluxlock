#!/usr/bin/env python3
"""Validate release versions; only create an absent tag on validated current main.

Without --github this is read-only and does not contact a remote or create tags.
The reusable release workflow is called only after main's application/browser CI.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def require_versioned_signature(path, version):
    """Check the signer's public format/version before publishing.

    This is a pipeline compatibility guard, not cryptographic verification.
    The native updater verifies both minisign signatures before trusting it.
    """
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024:
        raise ValueError('An ordinary bounded update signature is required')
    decoded = base64.b64decode(path.read_text(encoding='utf-8').strip(), validate=True).decode('utf-8')
    lines = decoded.splitlines()
    if len(lines) != 4 or not lines[2].startswith('trusted comment:'):
        raise ValueError('Unexpected minisign signature format')
    versions = [field[len('version:'):] for field in lines[2].split('\t') if field.startswith('version:')]
    if versions != [version]:
        raise ValueError('Update signature must carry exactly the release version')


def metadata(root):
    desktop = root / 'tauri-desktop'
    package = json.loads((desktop / 'package.json').read_text(encoding='utf-8'))
    lock = json.loads((desktop / 'package-lock.json').read_text(encoding='utf-8'))
    config = json.loads((desktop / 'src-tauri/tauri.conf.json').read_text(encoding='utf-8'))
    manifest = (desktop / 'src-tauri/Cargo.toml').read_text(encoding='utf-8')
    cargo_lock = (desktop / 'src-tauri/Cargo.lock').read_text(encoding='utf-8')
    rust = re.search(r'^version = "([^"]+)"$', manifest, re.M)
    locked = re.search(r'^name = "fluxlock"\nversion = "([^"]+)"$', cargo_lock, re.M)
    version = package['version']
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version):
        raise ValueError('A stable semantic version is required')
    if not rust or not locked or any(v != version for v in (
        lock['version'], lock['packages']['']['version'], config['version'],
        rust.group(1), locked.group(1),
    )):
        raise ValueError('Desktop, npm, Cargo and Tauri versions must match')
    return {'version': version, 'tag': 'v' + version}


def decision(ref, event, tag, head, main, existing):
    if ref == 'refs/heads/main' and event == 'push':
        # Never move a tag or publish a stale main run. Later commits with the
        # same application version must not publish that version again.
        return 'skip' if existing or head != main else 'create'
    if ref == 'refs/tags/' + tag and event == 'push':
        if existing != head:
            raise ValueError('The release tag must point to the tested checkout')
        return 'publish'
    raise ValueError('Publication requires a main push or matching version tag')


def git(*args, check=True):
    return subprocess.run(['git', *args], cwd=ROOT, check=check,
                          text=True, stdout=subprocess.PIPE).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--github', action='store_true')
    mode.add_argument('--check-signature', type=Path)
    args = parser.parse_args()
    info = metadata(ROOT)
    if args.check_signature:
        require_versioned_signature(args.check_signature, info['version'])
        print(json.dumps({'version': info['version'], 'signature': args.check_signature.name,
                          'scope': 'signed-comment format only; native updater verifies cryptography'}))
        return
    if not args.github:
        print(json.dumps(info))
        return
    head = git('rev-parse', 'HEAD')
    if head != os.environ['GITHUB_SHA']:
        raise ValueError('Checkout and workflow commit differ')
    remote_main = git('ls-remote', 'origin', 'refs/heads/main').split()
    if not remote_main:
        raise ValueError('Remote main is unavailable')
    existing = git('rev-parse', '-q', '--verify',
                   'refs/tags/' + info['tag'] + '^{commit}', check=False)
    action = decision(os.environ['GITHUB_REF'], os.environ['GITHUB_EVENT_NAME'],
                      info['tag'], head, remote_main[0], existing)
    if action == 'create':
        git('-c', 'user.name=github-actions[bot]', '-c',
            'user.email=41898282+github-actions[bot]@users.noreply.github.com',
            'tag', '-a', info['tag'], '-m', 'FluXlock ' + info['tag'], head)
        # No --force. A concurrent creator causes failure before publishing.
        git('push', 'origin', 'refs/tags/' + info['tag'])
    info.update(commit=head, publish='false' if action == 'skip' else 'true')
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        for key in ('tag', 'commit', 'publish'):
            output.write(key + '=' + info[key] + '\n')
    print(json.dumps(info))


if __name__ == '__main__':
    main()
