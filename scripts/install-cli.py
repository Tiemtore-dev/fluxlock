#!/usr/bin/env python3
"""Install or remove the standalone fluxlock binary. Dry-run unless --install or --uninstall is given."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

TARGETS = {
    'aarch64-apple-darwin': ('Darwin', 'arm64'),
    'x86_64-apple-darwin': ('Darwin', 'x86_64'),
    'x86_64-pc-windows-msvc': ('Windows', 'x86_64'),
    'x86_64-unknown-linux-gnu': ('Linux', 'x86_64'),
    'aarch64-unknown-linux-gnu': ('Linux', 'arm64'),
}


def cli_binary_name(system: str | None = None) -> str:
    active = system or platform.system()
    return 'fluxlock.exe' if active == 'Windows' else 'fluxlock'


def cli_alias_name(system: str | None = None) -> str:
    return 'fl.exe' if (system or platform.system()) == 'Windows' else 'fl'


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def binary_target(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError('Un fichier exécutable régulier (non-lien symbolique) est requis.')
    with path.open('rb') as source:
        header = source.read(64)
        if header[:4] == b'\xcf\xfa\xed\xfe' and len(header) >= 8:
            cpu = struct.unpack_from('<I', header, 4)[0]
            target = {
                0x0100000C: 'aarch64-apple-darwin',
                0x01000007: 'x86_64-apple-darwin',
            }.get(cpu)
            if target:
                return target
        if header[:6] == b'\x7fELF\x02\x01' and len(header) >= 20:
            machine = struct.unpack_from('<H', header, 18)[0]
            target = {
                62: 'x86_64-unknown-linux-gnu',
                183: 'aarch64-unknown-linux-gnu',
            }.get(machine)
            if target:
                return target
        if header[:2] == b'MZ' and len(header) == 64:
            offset = struct.unpack_from('<I', header, 60)[0]
            if not 64 <= offset <= 1024 * 1024:
                raise ValueError('En-tête PE invalide.')
            source.seek(offset)
            pe = source.read(6)
            if pe[:4] == b'PE\0\0' and pe[4:] in (b'\x64\x86', b'\x64\xaa'):
                return 'x86_64-pc-windows-msvc'
    raise ValueError('En-tête exécutable non reconnu ou architecture non prise en charge.')


def default_bin_dir(system: str | None = None) -> Path:
    active = system or platform.system()
    if active == 'Windows':
        local = os.environ.get('LOCALAPPDATA', '')
        if not local:
            raise ValueError('Variable LOCALAPPDATA absente ; précisez --bin-dir.')
        return Path(local) / 'FluXlock' / 'bin'
    home = Path.home()
    if not home.is_absolute() or home == Path('/'):
        raise ValueError('Répertoire HOME invalide ; précisez --bin-dir.')
    return home / '.local' / 'bin'


def ensure_safe_directory(directory: Path) -> None:
    if not directory.is_absolute():
        raise ValueError('Le répertoire cible doit être un chemin absolu.')
    parent = directory.parent
    if parent != directory and parent.exists() and parent.is_symlink():
        raise ValueError('Le répertoire parent ne peut pas être un lien symbolique.')
    if directory.is_symlink():
        raise ValueError('Le répertoire cible ne peut pas être un lien symbolique.')
    if not directory.exists():
        if os.name != 'nt' and not parent.exists():
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not directory.is_dir():
        raise ValueError('La cible n’est pas un répertoire valide.')
    if os.name != 'nt':
        stat_info = directory.lstat()
        if stat_info.st_uid != os.geteuid() or (stat_info.st_mode & 0o022) != 0:
            raise ValueError(
                'Le répertoire cible doit appartenir à votre compte sans écriture de groupe ni publique.'
            )


def is_in_path(directory: Path) -> bool:
    raw = os.environ.get('PATH', '')
    try:
        resolved_dir = directory.resolve()
    except OSError:
        resolved_dir = directory
    for entry in raw.split(os.pathsep):
        if not entry:
            continue
        candidate = Path(entry)
        if candidate == directory:
            return True
        try:
            if candidate.resolve() == resolved_dir:
                return True
        except OSError:
            continue
    return False


def path_instruction(directory: Path) -> str:
    if platform.system() == 'Windows':
        return f'$env:Path += ";{directory}"'
    return f'export PATH="{directory}:$PATH"'


def completion_destination(shell: str, command: str = 'fluxlock') -> Path:
    home = Path.home()
    if shell == 'bash':
        return home / '.local/share/bash-completion/completions' / command
    if shell == 'zsh':
        return home / '.zfunc' / ('_' + command)
    if shell == 'fish':
        return Path(os.environ.get('XDG_CONFIG_HOME', str(home / '.config'))) / 'fish/completions' / (command + '.fish')
    raise ValueError('Shell non pris en charge.')


def write_atomic_bytes(destination: Path, payload: bytes, mode: int) -> None:
    ensure_safe_directory(destination.parent)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as staged:
        staged.write(payload)
        staged.flush()
        os.fsync(staged.fileno())
        temporary = Path(staged.name)
    try:
        if os.name != 'nt':
            temporary.chmod(mode)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)


def run_install(args: argparse.Namespace) -> int:
    bin_dir = args.bin_dir.expanduser().absolute() if args.bin_dir else default_bin_dir()
    expected_name = cli_binary_name()
    destination = bin_dir / expected_name
    alias = bin_dir / cli_alias_name()

    if args.uninstall:
        if bin_dir.exists():
            ensure_safe_directory(bin_dir)
        # An unrelated fl command belongs to its owner. Refuse before removing
        # either name if it cannot be matched to the installed primary binary.
        if alias.exists() or alias.is_symlink():
            if (not destination.is_file() or not alias.is_file()
                    or sha256_file(alias) != sha256_file(destination)):
                raise ValueError('Alias fl différent du binaire fluxlock ; retrait refusé.')
        if not destination.exists() and not destination.is_symlink():
            print(f'Aucune commande installée à {destination}')
            return 0
        if destination.is_dir() and not destination.is_symlink():
            raise ValueError('Refus de supprimer un répertoire.')
        alias.unlink(missing_ok=True)
        destination.unlink()
        print(f'Commande supprimée : {destination}')
        return 0

    script_dir = Path(__file__).resolve().parent
    source = (args.binary.expanduser().absolute() if args.binary else (script_dir / expected_name))
    target = binary_target(source)
    if os.name != 'nt':
        st = source.lstat()
        if (st.st_mode & 0o022) != 0:
            raise ValueError('Le binaire source est accessible en écriture par d’autres comptes.')
    digest = sha256_file(source)

    print(f'Source      : {source}')
    print(f'Cible       : {target}')
    print(f'SHA-256     : {digest}')
    print(f'Destination : {destination}')
    print(f'Alias       : {alias}')
    if not args.install:
        print('Simulation uniquement. Ajoutez --install pour installer le binaire autonome.')
        return 0

    ensure_safe_directory(bin_dir)
    for entry in (destination, alias):
        if entry.exists() or entry.is_symlink():
            if entry.is_dir() and not entry.is_symlink():
                raise ValueError('Un répertoire occupe déjà l’emplacement cible.')
            same = (
                not entry.is_symlink()
                and entry.is_file()
                and sha256_file(entry) == digest
            )
            if not same and not args.replace:
                raise ValueError(
                    f'Un autre fichier existe à {entry}. Examinez-le avant --replace.'
                )

    payload = source.read_bytes()
    if hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError('Le binaire source a changé pendant l’installation ; réessayez.')
    write_atomic_bytes(alias, payload, 0o755)
    write_atomic_bytes(destination, payload, 0o755)

    if not args.no_verify:
        machine = {'AMD64': 'x86_64', 'aarch64': 'arm64'}.get(platform.machine(), platform.machine())
        if TARGETS.get(target) == (platform.system(), machine):
            for entry in (destination, alias):
                completed = subprocess.run(
                    [str(entry), '--version'], check=True, capture_output=True,
                    text=True, timeout=30,
                )
                if not completed.stdout.strip().startswith('fluxlock '):
                    raise ValueError('Le binaire installé ne répond pas avec l’identité fluxlock attendue.')

    if args.completions:
        completed = subprocess.run(
            [str(destination), 'completion', args.completions],
            check=True,
            capture_output=True,
            timeout=30,
        )
        comp_dest = completion_destination(args.completions)
        write_atomic_bytes(comp_dest, completed.stdout, 0o644)
        write_atomic_bytes(completion_destination(args.completions, 'fl'), completed.stdout, 0o644)
        print(f'Complétions : {comp_dest}')

    print('Installation terminée (aucune application graphique requise).')
    print('Commandes : fluxlock et fl (même CLI, mêmes protections).')
    if not is_in_path(bin_dir):
        print('Ajoutez ce dossier à votre PATH :')
        print(f'    {path_instruction(bin_dir)}')
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, help='Chemin du binaire fluxlock à installer')
    parser.add_argument('--bin-dir', type=Path, help='Répertoire binaire utilisateur cible')
    parser.add_argument('--install', action='store_true', help='Exécuter l’installation atomique')
    parser.add_argument('--replace', action='store_true', help='Remplacer un binaire différent existant')
    parser.add_argument('--uninstall', action='store_true', help='Supprimer fluxlock du répertoire cible')
    parser.add_argument('--completions', choices=['bash', 'zsh', 'fish'], help='Installer les complétions shell')
    parser.add_argument('--no-verify', action='store_true', help='Ne pas exécuter --version après copie')
    args = parser.parse_args()
    if args.install and args.uninstall:
        parser.error('--install et --uninstall sont mutuellement exclusifs.')
    try:
        raise SystemExit(run_install(args))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
