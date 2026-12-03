#!/usr/bin/env python3
"""Check the desktop-only CLI/agent exclusion in a built Android APK.

Static artifact check, not a substitute for executing the app on Android.
"""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

MARKERS = (b'ssh_agent_change', b'ssh_agent_status', b'fluxlock-cli/2',
           'Mode développeur'.encode('utf-8'))


def scan(stream):
    found = set()
    digest = hashlib.sha256()
    carry = b''
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        digest.update(chunk)
        data = carry + chunk
        found.update(marker.decode('utf-8') for marker in MARKERS if marker in data)
        carry = data[-max(map(len, MARKERS)):]
    return sorted(found), digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk', type=Path, required=True)
    parser.add_argument('--web-root', type=Path,
                        help='Exact frontend source bundle used by the APK build (assets are embedded/compressed in Rust)')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    files = []
    failures = []
    with zipfile.ZipFile(args.apk) as package:
        members = package.infolist()
        if len(members) > 10000 or len({member.filename for member in members}) != len(members):
            parser.error('Invalid or excessive APK member table')
        for member in members:
            name = member.filename
            if Path(name).name in {'fluxlock', 'fluxlock.exe', 'fl', 'fl.exe', 'securevault-cli', 'securevault-cli.exe'}:
                failures.append({'file': name, 'reason': 'CLI executable in Android package'})
            if not (name.startswith('lib/') and name.endswith('.so') or
                    name.startswith('assets/') and name.endswith('.js')):
                continue
            if member.file_size > 512 * 1024 * 1024:
                parser.error('APK member exceeds the verification limit')
            with package.open(member) as stream:
                markers, digest = scan(stream)
            files.append({'file': name, 'bytes': member.file_size, 'sha256': digest,
                          'desktop_markers': markers})
            if markers:
                failures.append({'file': name, 'markers': markers})
    if args.web_root:
        for path in sorted(args.web_root.rglob('*.js')):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
                parser.error('Invalid frontend source bundle member')
            with path.open('rb') as stream:
                markers, digest = scan(stream)
            name = 'web-source/' + path.relative_to(args.web_root).as_posix()
            files.append({'file': name, 'bytes': path.stat().st_size, 'sha256': digest,
                          'desktop_markers': markers})
            if markers:
                failures.append({'file': name, 'markers': markers})
    native = {Path(item['file']).parts[1] for item in files if item['file'].startswith('lib/')}
    if native != {'arm64-v8a', 'armeabi-v7a'}:
        failures.append({'reason': 'Expected both supported Android ABIs', 'actual': sorted(native)})
    web_verified = any(item['file'].endswith('.js') for item in files)
    if args.web_root and not web_verified:
        failures.append({'reason': 'No bundled JavaScript was verified'})
    report = {'result': 'FAIL' if failures else 'PASS', 'failures': failures, 'files': files,
              'web_source_verified': web_verified,
              'scope': 'APK native exclusion and optional matching frontend source bundle; no Android runtime claim'}
    with args.output.open('x', encoding='utf-8') as output:
        json.dump(report, output, indent=2, ensure_ascii=False)
        output.write('\n')
    print(json.dumps({'result': report['result'], 'files': len(files), 'failures': failures}, ensure_ascii=False))
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
