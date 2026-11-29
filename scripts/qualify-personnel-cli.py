#!/usr/bin/env python3
"""Native cross-platform CLI/mTLS/OpenSSH recipe using synthetic profiles only."""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import tempfile
import time


def stop_service(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if args.output.exists():
        parser.error('Use a new output file to preserve previous proof')
    password = 'synthetic platform qualification master'
    checks = []
    daemon = None
    result = {'platform': platform.platform(), 'machine': platform.machine(),
              'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'fixtures_only': True, 'checks': checks, 'result': 'FAIL'}
    environment = dict(os.environ)
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)

    def check(value, description):
        if not value:
            raise RuntimeError(description)
        checks.append(description)

    try:
        with tempfile.TemporaryDirectory(prefix='fluxlock-platform-') as directory, ExitStack() as cleanup:
            base = Path(directory).resolve()
            root = base / 'profile'

            def cli(words, record=None, profile=root, success=True):
                process = subprocess.run(
                    [str(binary), '--root', str(profile), '--json', '--password-stdin'] + words,
                    input=password + '\n' + (json.dumps(record) if record is not None else ''),
                    capture_output=True, text=True, cwd=base, env=environment, timeout=90)
                check(password not in process.stdout + process.stderr, 'master absent from CLI output')
                value = json.loads(process.stdout)
                outcome = (process.returncode == 0) == success and value['ok'] == success
                # Error text is a fixed backend message; the master is redacted at reporting.
                check(outcome, 'CLI ' + ' '.join(words[:3]) + (' accepted' if success else ' refused')
                      + ('' if outcome else ' :: ' + str(value.get('error'))[:300]))
                return value.get('data') if success else value.get('error')

            def tool(words, env, data=None, success=True):
                process = subprocess.run(words, input=data, capture_output=True, text=True,
                                         cwd=base, env=env, timeout=30)
                check((process.returncode == 0) == success,
                      Path(words[0]).name + ' ' + ' '.join(words[1:3]) +
                      (' accepted' if success else ' refused'))
                return process.stdout

            def ident(value):
                return value['id'] if isinstance(value, dict) else value

            vault = cli(['vault', 'create', '--name', 'Platform fixture',
                         '--username', 'fixture', '--email', 'fixture@example.test'])
            entry = ident(cli(['item', 'create', 'passwords'],
                              {'title': 'Platform', 'password': 'synthetic item only'}))
            listing = cli(['item', 'list', 'passwords'])
            check('synthetic item only' not in json.dumps(listing), 'list does not reveal password')
            note = ident(cli(['item', 'create', 'notes'], {'title': 'Note', 'body': 'synthetic body',
                             'attachment_name': 'fixture.bin',
                             'attachment_data': base64.b64encode(b'synthetic attachment').decode()}))
            totp = ident(cli(['item', 'create', 'totp'], {
                'secret_or_uri': 'JBSWY3DPEHPK3PXP', 'issuer': 'Fixture', 'account': 'platform',
                'algorithm': 'SHA256', 'digits': 7, 'period': 45}))
            check(len(cli(['totp', 'code', str(totp)])['code']) == 7, 'standalone TOTP7')
            key = ident(cli(['key', 'generate', '--name', 'Chosen SSH',
                             '--kind', 'ssh', '--algorithm', 'ssh-ed25519']))
            archive = base / 'backup.svbackup'
            cli(['backup', 'create', '--output', str(archive)])
            destination = base / 'restored'
            cli(['vault', 'create', '--name', 'Restored', '--username', 'fixture',
                 '--email', 'fixture@example.test'], profile=destination)
            cli(['backup', 'restore', str(archive)], {'archive_password': password}, profile=destination)
            check(cli(['item', 'get', 'notes', str(note), '--reveal'], profile=destination)['body']
                  == 'synthetic body', 'note restored independently')
            attachment = base / 'attachment.bin'
            cli(['file', 'attachment', str(note), '--output', str(attachment)], profile=destination)
            check(attachment.read_bytes() == b'synthetic attachment', 'attachment restored independently')

            log_path = base / 'service.log'
            with log_path.open('w', encoding='utf-8') as log:
                daemon = subprocess.Popen(
                    [str(binary), '--root', str(root), '--password-stdin',
                     'serve', '--unlock', '--ttl', '180'], cwd=base, env=environment,
                    stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, text=True)
                cleanup.callback(stop_service, daemon)
                daemon.stdin.write(password + '\n')
                daemon.stdin.close()
                # Wait until the catalogue/session belongs to the server before
                # probing. A transient absent socket must not race its startup.
                deadline = time.monotonic() + 45
                while 'Service CLI local actif' not in log_path.read_text(encoding='utf-8'):
                    if daemon.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('Authenticated local service did not start')
                    time.sleep(0.1)
                time.sleep(0.2)
                check(cli(['status'])['unlocked_vault_id'] == vault['id'], 'real local mTLS service')
                check(cli(['item', 'get', 'passwords', str(entry), '--reveal'])['password']
                      == 'synthetic item only', 'authenticated IPC reveals only requested entry')
                grant = cli(['ssh', 'start', '--ids', str(key), '--ttl', '120',
                             '--max-signatures', '2', '--purpose', 'git', '--without-confirmation'])
                check(grant['running'] and len(grant['keys']) == 1, 'only selected agent identity')
                agent_env = dict(environment, SSH_AUTH_SOCK=grant['endpoint'])
                if os.name == 'nt':
                    tools = Path(os.environ['SystemRoot']) / 'System32/OpenSSH'
                    add, keygen = tools / 'ssh-add.exe', tools / 'ssh-keygen.exe'
                else:
                    add, keygen = (shutil.which('ssh-add'), shutil.which('ssh-keygen'))
                    if not add or not keygen:
                        raise RuntimeError('OpenSSH consumers are required for this recipe')
                    add, keygen = Path(add), Path(keygen)
                check(add.is_file() and keygen.is_file(), 'independent native OpenSSH consumers available')
                public = grant['keys'][0]['public_key']
                check(public.split()[1] in tool([str(add), '-L'], agent_env), 'OpenSSH lists selected public key')
                pub = base / 'chosen.pub'
                pub.write_text(public + '\n', encoding='utf-8')
                content = base / 'signed.txt'
                content.write_text('synthetic signed content\n', encoding='utf-8')
                sign = [str(keygen), '-Y', 'sign', '-U', '-f', str(pub), '-n', 'git', str(content)]
                tool(sign, agent_env)
                allowed = base / 'allowed'
                allowed.write_text('fixture@example.test namespaces="git" ' + public + '\n', encoding='utf-8')
                verify = [str(keygen), '-Y', 'verify', '-f', str(allowed), '-I', 'fixture@example.test',
                          '-n', 'git', '-s', str(content) + '.sig']
                tool(verify, agent_env, content.read_text(encoding='utf-8'))
                tool(verify, agent_env, 'modified content', success=False)
                cli(['lock'])
                cli(['item', 'get', 'passwords', str(entry), '--reveal'], success=False)
                (base / 'signed.txt.sig').unlink()
                tool(sign, agent_env, success=False)
                if os.name != 'nt':
                    daemon.send_signal(signal.SIGINT)
                    check(daemon.wait(timeout=90) == 0, 'service graceful Unix shutdown')
                else:
                    # All requests have finished; native lock already revoked
                    # the secrets. Do not claim Ctrl-C lifecycle on this branch.
                    daemon.terminate()
                    daemon.wait(timeout=30)
                check(password not in log_path.read_text(encoding='utf-8'), 'master absent from service log')
            result['result'] = 'PASS'
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        result['failure'] = str(error).replace(password, '[redacted]')
    finally:
        if daemon is not None and daemon.poll() is None:
            stop_service(daemon)
        with args.output.open('x', encoding='utf-8') as output:
            json.dump(result, output, indent=2, ensure_ascii=False)
            output.write('\n')
    print(json.dumps({'result': result['result'], 'checks': len(checks),
                      'proof': str(args.output)}, ensure_ascii=False))
    return 0 if result['result'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
