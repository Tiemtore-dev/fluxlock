#!/usr/bin/env python3
"""Launch the explicit one-time catalog repair; vault authentication stays native."""
import argparse
from pathlib import Path
import platform
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--app', type=Path, required=True, help='Application FluXlock corrigée')
args = parser.parse_args()
app = args.app.resolve(strict=True)
if platform.system() != 'Darwin' or not app.is_dir() or app.suffix != '.app':
    parser.error('Ce lanceur attend un paquet .app macOS existant.')
subprocess.run(['open', '-n', str(app), '--args', '--repair-legacy-documents-once'], check=True)
print('Déverrouillez le coffre dans FluXlock. La réparation authentifiée aura lieu avant la synchronisation.')
