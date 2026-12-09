"""Authenticate bundled native libraries against the selected builder inputs."""
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

SDK_LIBRARIES = ('libprotoident.so.2', 'libtrace.so.7', 'libwandio.so.6', 'libndpi.so.4')
SDK_SEARCH_PATHS = ('/usr/local/lib/', '/usr/lib/')
_PINNED_FROM = re.compile(r'^FROM\s+(?:--platform=\S+\s+)?(\S+@sha256:[0-9a-f]{64})\s+AS\s+(\S+)\s*$', re.I)
_COPY_FROM = re.compile(r'^COPY\s+--from=(\S+)\s+(/\S*)\s+(/\S*)\s*$', re.I)


def pinned_sdk_copies(recipe):
    """(image@digest, source, destination) for each COPY from a digest-pinned stage, in order."""
    stages, copies = {}, []
    for line in recipe.splitlines():
        line = line.strip()
        if match := _PINNED_FROM.match(line):
            stages[match.group(2)] = match.group(1)
        elif (match := _COPY_FROM.match(line)) and match.group(1) in stages:
            copies.append((stages[match.group(1)], match.group(2), match.group(3)))
    return copies


def supplier_recipe(supplier, root=None):
    """The builder Dockerfile at the lock's recipe revision, if the supplier is a pinned builder."""
    root = Path(root) if root else Path(__file__).resolve().parents[2]
    lock = json.loads((root / 'docker/builders/images.lock.json').read_text())
    variant = next((name for name, ref in lock['images'].items() if ref == supplier), None)
    if variant is None:
        return None
    path = f"{lock['recipe_revision']}:docker/builders/{variant}-builder.Dockerfile"
    return subprocess.check_output(['git', '-C', str(root), 'show', path], text=True)


def read_image_file(image, path):
    container = subprocess.check_output(['docker', 'create', '--platform', 'linux/amd64', image, '/none'], text=True).strip()
    try:
        result = subprocess.run(['docker', 'cp', '-L', f'{container}:{path}', '-'], capture_output=True)
        if result.returncode:
            return None
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
            member = next(m for m in archive.getmembers() if m.isfile())
            return archive.extractfile(member).read()
    finally:
        subprocess.run(['docker', 'rm', container], capture_output=True)


def sdk_evidence(supplier, library, recipe, read=read_image_file):
    """Match a bundled library to the digest-pinned SDK image the supplier recipe copied it from.

    Returns None when the recipe copies from no pinned SDK; raises when it does but none holds the library.
    """
    copies = pinned_sdk_copies(recipe or '')
    if not copies:
        return None
    library = Path(library)
    digest = hashlib.sha256(library.read_bytes()).hexdigest()
    for directory in SDK_SEARCH_PATHS:
        path = directory + library.name
        for image, source, destination in reversed(copies):
            if not path.startswith(destination):
                continue
            sdk_path = source.rstrip('/') + '/' + path[len(destination):].lstrip('/')
            data = read(image, sdk_path)
            if data is None:
                continue
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f'bundled native library bytes differ from pinned SDK {image}: {library.name}')
            supplied = read(supplier, path)
            if supplied is None or hashlib.sha256(supplied).hexdigest() != digest:
                raise ValueError(f'supplier {path} differs from pinned SDK {image}')
            return dict(sdkImage=image, sdkPath=sdk_path, supplierLibrarySHA256=digest)
    raise ValueError('no digest-pinned SDK origin for ' + library.name)


UBUNTU_LIBRARIES = {
    'libprotoident.so.2': ('LibtraceTeam/libprotoident', 'PROTOIDENT_VERSION', '2.0.15-2', '2b43a492fe1d7ada2e7b7b164c8e35220b35bf816bd971c7f77decc74b69801e'),
    'libtrace.so.7': ('LibtraceTeam/libtrace', 'LIBTRACE_VERSION', '4.0.34-1', 'b3e73b9ca6757094047295937ab4d834155a0c64674f499132b56e8f81f8fcc9'),
    'libwandio.so.6': ('LibtraceTeam/wandio', 'WANDIO_VERSION', '4.2.7-1', '45021795b5c4d1609ba509358e730ea605c4c9621704d75214abb003f37602ab'),
}


def ubuntu_source(name):
    repo, _, version, source_hash = UBUNTU_LIBRARIES[name]
    return dict(requiresSupplierEvidence=False, license='LGPL-3.0-or-later',
                correspondingSource='https://github.com/' + repo + '/archive/refs/tags/' + version + '.tar.gz',
                sourceSHA256=source_hash, supplierVersion=version)


def libtrace_evidence(image, library, history):
    library = Path(library)
    repo, argument, version, source_hash = UBUNTU_LIBRARIES[library.name]
    if argument + '=' + version not in history or source_hash not in history or 'https://github.com/' + repo + '/archive/refs/tags/' not in history:
        raise ValueError('supplier build history does not confirm source/version/hash for ' + library.name)
    output = subprocess.check_output(['docker', 'run', '--rm', '--platform', 'linux/amd64', '--cpus=2', '--network=none', '--entrypoint', 'sha256sum', image, '/usr/local/lib/' + library.name], text=True)
    digest = hashlib.sha256(library.read_bytes()).hexdigest()
    if output.split()[0] != digest:
        raise ValueError('bundled native library bytes differ from the selected supplier')
    return dict(requiresSupplierEvidence=False, license='LGPL-3.0-or-later',
                correspondingSource='https://github.com/' + repo + '/archive/refs/tags/' + version + '.tar.gz',
                sourceSHA256=source_hash, supplierLibrarySHA256=digest, supplierVersion=version,
                supplierBuildArgument=argument + '=' + version)


def yara_evidence(image, library, root=None):
    root = Path(root) if root else Path(__file__).resolve().parents[2]
    command = 'sha256sum /usr/local/lib/libyara_x_capi.so; pkg-config --modversion yara_x_capi; cat /opt/netcap-native/yara-x.env; sha256sum /opt/netcap-native/build-yara-x.sh /opt/netcap-native/install-yara-rust.sh'
    output = subprocess.check_output(['docker', 'run', '--rm', '--platform', 'linux/amd64', '--cpus=2', '--network=none', '--entrypoint', 'sh', image, '-ec', command], text=True)
    lines = output.splitlines()
    expected = dict(line.split('=', 1) for line in (root / 'scripts/yara-x.env').read_text().splitlines() if '=' in line)
    actual = dict(line.split('=', 1) for line in lines[2:] if '=' in line)
    if actual != expected or lines[1] != expected['YARA_X_VERSION']:
        raise ValueError('supplier YARA-X version/source pins differ from this release')
    library_hash = hashlib.sha256(Path(library).read_bytes()).hexdigest()
    if lines[0].split()[0] != library_hash:
        raise ValueError('bundled YARA-X bytes differ from the selected supplier')
    recipes = {}
    for recipe in ('build-yara-x.sh', 'install-yara-rust.sh'):
        digest = hashlib.sha256((root / 'scripts' / recipe).read_bytes()).hexdigest()
        if not any(line.split() == [digest, '/opt/netcap-native/' + recipe] for line in lines[2:] if '=' not in line):
            raise ValueError('supplier YARA-X recipe differs from this release: ' + recipe)
        recipes[recipe] = digest
    return dict(requiresSupplierEvidence=False, license='BSD-3-Clause',
                correspondingSource='https://github.com/VirusTotal/yara-x/archive/refs/tags/v' + expected['YARA_X_VERSION'] + '.tar.gz',
                sourceSHA256=expected['YARA_X_SHA256'], supplierLibrarySHA256=library_hash,
                supplierRecipes=recipes, supplierVersion=lines[1])
