"""Integrity-checked copyright files required by Linux packaging."""
import hashlib
from pathlib import Path

DIRECTORY = Path(__file__).resolve().parent / 'runtime-notices'

# COPYRIGHT from the upstream musl-1.2.6 tarball, verified against Alpine's
# APKBUILD SHA-512 via https://distfiles.alpinelinux.org/distfiles/v3.24/.
MUSL_COPYRIGHT = {
    '1.2.6': 'b870108ec5e7790e9f9919064f1b9421d62d5f9b0e6c230c6adf7ea2da62e97b',
}


def musl_copyright(version, directory=DIRECTORY):
    if version not in MUSL_COPYRIGHT:
        raise ValueError(f'Missing pinned musl COPYRIGHT for {version}; vendor it before releasing')
    body = (directory / f'musl-{version}.txt').read_bytes()
    if hashlib.sha256(body).hexdigest() != MUSL_COPYRIGHT[version]:
        raise ValueError(f'musl {version} COPYRIGHT hash mismatch')
    return body
