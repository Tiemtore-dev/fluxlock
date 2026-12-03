#!/usr/bin/env python3
"""Package the standalone fluxlock binary for GUI-less installation."""
from __future__ import annotations
import argparse
import importlib.util
from pathlib import Path
import time
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TARGETS = (
    'aarch64-apple-darwin',
    'x86_64-apple-darwin',
    'x86_64-pc-windows-msvc',
    'x86_64-unknown-linux-gnu',
)


def load_module(name: str, relative_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


INSTALLATION_GUIDE = """# CLI autonome FluXlock (`fluxlock`)

Cette archive installe `fluxlock` et son alias `fl` **sans nécessiter l’application graphique FluXlock**.
Elle utilise exactement le même format de coffre chiffré SQLite/Argon2id/AES-256-GCM/SENC v2
que l’application Desktop et s’y connecte automatiquement par mTLS 1.3 post-quantique si
l’application graphique est installée ultérieurement sur le même compte.

## 1. Installation (simulation par défaut)

Décompressez cette archive dans un dossier privé, puis examinez la simulation :

    python3 install-cli.py

Appliquez ensuite l’installation atomique dans `~/.local/bin` (macOS/Linux) ou
`%LOCALAPPDATA%\\FluXlock\\bin` (Windows) :

    python3 install-cli.py --install

Ajoutez `--replace` uniquement pour remplacer un binaire différent déjà présent, ou
`--completions zsh` (`bash`, `fish`) pour installer l’auto-complétion.

## 2. Utilisation autonome sans interface graphique

Les réponses sont lisibles en texte par défaut. Pour vos scripts, ajoutez `--json` :

    fluxlock --json status
    fl vault list

`rpc` conserve toujours le protocole JSON. Les erreurs en texte vont vers stderr.
Les secrets exigent toujours les commandes de révélation ou d’export explicites.

Créer un coffre chiffré local :

    fluxlock vault create --name "Serveur" --username "ops" --email "ops@example.org"

Chiffrer ou exporter des fichiers volumineux en streaming (sans limite de 32 Mio) :

    fluxlock file add ./archive.tar.zst
    fluxlock file export 1 --output ./archive-restored.tar.zst

Ouvrir une session locale bornée en mémoire (mTLS 1.3 `X25519MLKEM768`, aucun secret sur disque) :

    fluxlock serve --unlock --ttl 600

Ou démarrer directement l’agent SSH Personnel en une seule commande au premier plan :

    fluxlock ssh start --foreground --ids 1 --ttl 300 --max-signatures 5 --purpose both
"""


def write_executable_member(archive: zipfile.ZipFile, source: Path, arcname: str) -> None:
    stat_info = source.stat()
    timestamp = time.gmtime(stat_info.st_mtime)[:6]
    info = zipfile.ZipInfo(filename=arcname, date_time=timestamp)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix permissions preserved on macOS/Linux extraction
    info.external_attr = (0o100755 & 0xFFFF) << 16
    with source.open('rb') as reader, archive.open(info, 'w') as writer:
        for chunk in iter(lambda: reader.read(1024 * 1024), b''):
            writer.write(chunk)


def package_cli(target: str, output_dir: Path, binary_override: Path | None = None) -> Path:
    if target not in TARGETS:
        raise ValueError('Unsupported desktop CLI target')
    release_meta = load_module('release_metadata', 'scripts/release-metadata.py')
    installer = load_module('install_cli', 'scripts/install-cli.py')
    app_version = release_meta.metadata(ROOT)['version']

    binary_name = 'fluxlock.exe' if 'windows' in target else 'fluxlock'
    source = (
        binary_override
        if binary_override is not None
        else ROOT / 'tauri-desktop/src-tauri/target' / target / 'release' / binary_name
    )
    if source.is_symlink() or not source.is_file() or source.stat().st_size == 0:
        raise ValueError(f'The compiled CLI binary is missing or invalid: {source}')
    detected = installer.binary_target(source)
    if detected != target:
        raise ValueError(f'Binary architecture mismatch: expected {target}, got {detected}')

    output_dir.mkdir(parents=True, exist_ok=True)
    archive_path = output_dir / f'FluXlock-cli_{app_version}_{target}.zip'
    with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as package:
        write_executable_member(package, source, binary_name)
        write_executable_member(package, ROOT / 'scripts/install-cli.py', 'install-cli.py')
        package.writestr('INSTALLATION.md', INSTALLATION_GUIDE)
    return archive_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=TARGETS, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--binary', type=Path, help='Optional explicit path to compiled/signed fluxlock')
    args = parser.parse_args()
    try:
        archive = package_cli(args.target, args.output, args.binary)
    except (ValueError, OSError) as error:
        parser.exit(1, f'{error}\n')
    print(archive)


if __name__ == '__main__':
    main()
