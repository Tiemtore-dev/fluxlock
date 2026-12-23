"""Prepare a verified, architecture-specific Rclone sidecar for desktop bundles."""
import hashlib
from pathlib import Path
import shutil
import tempfile
import urllib.request
import zipfile

VERSION = '1.76.1'
ARTIFACTS = {
    'aarch64-apple-darwin': ('osx-arm64', 'f8a11796fca19cf93e8f2ea9975c63ce976b48975af3f3ccf734441479eac292'),
    'x86_64-apple-darwin': ('osx-amd64', 'e87e6578a46f1f4fc6c47f06cc998b738c6ef4499ead8409f1a85fef63386213'),
    'x86_64-unknown-linux-gnu': ('linux-amd64', '76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31'),
    'x86_64-pc-windows-msvc': ('windows-amd64', 'dd427474e0cdb8bf1461c742340c893f153ec7bede92e5c1c80659248ec1dfa8'),
}
MAX_ARCHIVE = 150 * 1024 * 1024


def prepare(target, output, binary_target, archive=None):
    platform, expected = ARTIFACTS[target]
    name = f'rclone-v{VERSION}-{platform}'
    extension = '.exe' if 'windows' in target else ''
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        downloaded = Path(temporary) / 'rclone.zip'
        if archive is None:
            request = urllib.request.Request(f'https://downloads.rclone.org/v{VERSION}/{name}.zip', headers={'User-Agent': 'FluXlock-package'})
            with urllib.request.urlopen(request, timeout=90) as response, downloaded.open('xb') as out:
                total = 0
                for chunk in iter(lambda: response.read(1024 * 1024), b''):
                    total += len(chunk)
                    if total > MAX_ARCHIVE:
                        raise ValueError('Rclone archive too large')
                    out.write(chunk)
        else:
            downloaded = archive
        if downloaded.stat().st_size > MAX_ARCHIVE:
            raise ValueError('Rclone archive too large')
        with downloaded.open('rb') as file:
            sha = hashlib.sha256()
            for chunk in iter(lambda: file.read(1024 * 1024), b''):
                sha.update(chunk)
            if sha.hexdigest() != expected:
                raise ValueError('Rclone release checksum mismatch')
        with zipfile.ZipFile(downloaded) as package:
            entry = package.getinfo(f'{name}/rclone{extension}')
            if entry.file_size > 200 * 1024 * 1024:
                raise ValueError('Rclone executable too large')
            destination = output / f'rclone-{target}{extension}'
            with package.open(entry) as source, destination.open('xb') as out:
                shutil.copyfileobj(source, out)
        destination.chmod(0o755)
        if binary_target(destination) != target:
            raise ValueError('Rclone executable architecture mismatch')
        return str(output / 'rclone')
