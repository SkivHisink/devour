#!/usr/bin/env python3
"""Prepare the pinned Windows-only Go overlays before the offline engine build."""

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile


REPO = Path(__file__).resolve().parents[1]
OUT = REPO / 'out'
RECORD = REPO / 'packaging/hysteria-v2.12.1-security/windows-go-1.26.12-dependencies.json'
PIN = json.loads(RECORD.read_text(encoding='utf-8'))
# The RHY20005 receipt pins RECORD byte for byte. Xray source revisions have
# their own staging record and keep the same dependency and module-file pins.
XRAY_STAGING_RECORD = REPO / 'packaging/xray-v26.3.27-security/windows/staging-inputs.json'
XRAY_STAGING = json.loads(XRAY_STAGING_RECORD.read_text(encoding='utf-8'))
ENGINE_PINS = dict(PIN['engines'])
ENGINE_PINS['xray-core'] = dict(
    ENGINE_PINS['xray-core'], baseTree=XRAY_STAGING['baseTree'], stageTree=XRAY_STAGING['stageTree'])
MODULES = PIN['modules']
PION = 'github.com/pion/dtls/v3'
NET_MODULES = {'golang.org/x/net', 'golang.org/x/crypto', 'golang.org/x/sys', 'golang.org/x/text'}
ENGINES = {
    'amneziawg-windows': NET_MODULES,
    'xray-core': NET_MODULES | {'github.com/andybalholm/brotli', 'github.com/klauspost/compress'},
    'hysteria': set(MODULES),
    'client-api-udp': NET_MODULES,
}
ADDED_PACKAGES = {
    'golang.org/x/net': {'http2/hpack', 'http/internal/httpcommon'},
    'golang.org/x/crypto': {'internal/poly1305', 'internal/alias', 'hkdf'},
    'github.com/andybalholm/brotli': {'matchfinder'},
    'github.com/stretchr/testify': {'internal/difflib', 'internal/spew'},
    'golang.org/x/sys': {'windows/registry'},
    'github.com/pion/transport/v5': {'', 'packetio', 'deadline', 'netctx', 'replaydetector', 'stdnet'},
}


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def protected(relative):
    return ('secrets' in {part.casefold() for part in relative.parts}
            or relative.name.casefold().startswith('.env')
            or relative.suffix.casefold() in {'.key', '.pem', '.pfx'})


def tree_fingerprint(root, exclusions):
    rows = [f'{name}\tEXCLUDED_TEST_FIXTURE\n' for name in exclusions]
    status = root.lstat()
    if stat.S_ISLNK(status.st_mode) or getattr(status, 'st_file_attributes', 0) & 0x400:
        raise ValueError(f'Source root is a link or reparse point: {root}')
    for current, directories, files in os.walk(root):
        directory = Path(current)
        for name in directories + files:
            path = directory / name
            status = path.lstat()
            if stat.S_ISLNK(status.st_mode) or getattr(status, 'st_file_attributes', 0) & 0x400:
                raise ValueError(f'Source tree contains a link or reparse point: {path}')
        for name in files:
            path = directory / name
            rel = path.relative_to(root)
            relative = rel.as_posix()
            if relative in exclusions:
                continue
            if protected(rel) or any(not 32 <= ord(ch) < 127 for ch in relative):
                raise ValueError(f'Source tree contains a protected or invalid path: {relative}')
            rows.append(f'{relative}\t{path.stat().st_size}\t{sha256_file(path)}\n')
    return [len(rows), hashlib.sha256(''.join(sorted(rows)).encode()).hexdigest()]


def download(url, output, digest, directory):
    if not output.resolve().is_relative_to(directory):
        raise ValueError(f'Download path escapes the pinned cache: {output}')
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        if sha256_file(output) != digest:
            raise ValueError(f'Pinned download digest mismatch: {output}')
        return output
    with tempfile.NamedTemporaryFile(prefix=output.name + '.', dir=output.parent, delete=False) as stream:
        partial = Path(stream.name)
    try:
        with urllib.request.urlopen(url, timeout=60) as reply, partial.open('wb') as stream:
            shutil.copyfileobj(reply, stream)
        if sha256_file(partial) != digest:
            raise ValueError(f'Pinned download digest mismatch: {url}')
        partial.rename(output)
    finally:
        partial.unlink(missing_ok=True)
    return output


def source_member(relative):
    return (not any(part.startswith('.') for part in relative.parts) and not protected(relative)
            and not relative.name.endswith('_test.go') and relative.name not in {'go.mod', 'go.sum'})


def pion_upstream_sources(archive):
    checked = {}
    with tarfile.open(archive, 'r:gz') as source:
        for member in source:
            if not member.isfile():
                continue
            rel = PurePosixPath(*PurePosixPath(member.name).parts[1:])
            if rel.parts and source_member(rel):
                with source.extractfile(member) as stream:
                    checked[rel] = hashlib.sha256(stream.read()).hexdigest()
    return checked


def download_archives(directory, active):
    def fetch(item):
        module, info = item
        version = info['version']
        path = download(f'https://proxy.golang.org/{module}/@v/{version}.zip',
                        directory / module / (version + '.zip'), info['zipSha256'], directory)
        return module, path

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        archives = dict(pool.map(fetch, ((module, MODULES[module]) for module in sorted(active))))
    if PION not in active:
        return archives, {}
    pion_source = MODULES[PION]['upstreamSource']
    archive = download(pion_source['url'], directory / 'pion-dtls-upstream.tar.gz', pion_source['sha256'], directory)
    return archives, pion_upstream_sources(archive)


def rewrite_vendor(base, output, active, archives, pion_sources):
    vendor = output / 'vendor'
    original_vendor = base / 'vendor'
    blocks = re.split(r'(?m)(?=^# )', (original_vendor / 'modules.txt').read_text(encoding='utf-8'))
    package_blocks = {}
    current_packages = {}
    for index, block in enumerate(blocks):
        header = re.match(r'^# (\S+) ', block)
        if not header or header[1] not in active:
            continue
        module = header[1]
        if module in package_blocks:
            raise ValueError(f'Duplicate vendor block for {module}')
        package_blocks[module] = index
        current_packages[module] = {line.removeprefix(module).lstrip('/')
                                    for line in block.splitlines() if line.startswith(module)}

    for module in sorted(active):
        version = MODULES[module]['version']
        prefix = module + '@' + version + '/'
        old_tree = original_vendor / module
        previous_files = {PurePosixPath(file.relative_to(old_tree).as_posix())
                          for file in old_tree.rglob('*') if file.is_file()}
        included = current_packages.get(module, set()) | ADDED_PACKAGES.get(module, set())
        imported = set()
        with zipfile.ZipFile(archives[module]) as archive:
            mod = archive.read(prefix + 'go.mod').decode('utf-8')
            minimum_go = re.search(r'(?m)^go (\S+)', mod)[1]
            for entry in archive.infolist():
                if entry.is_dir():
                    continue
                if not entry.filename.startswith(prefix):
                    raise ValueError(f'Unexpected module archive member: {entry.filename}')
                relative = PurePosixPath(entry.filename[len(prefix):])
                if not relative.parts or relative.is_absolute() or '..' in relative.parts or '\\' in entry.filename or ':' in entry.filename:
                    raise ValueError(f'Unsafe module archive path: {entry.filename}')
                if not source_member(relative):
                    continue
                package = '' if relative.parent == PurePosixPath('.') else relative.parent.as_posix()
                license_file = relative.name in {'LICENSE', 'COPYING', 'PATENTS', 'NOTICE'} or relative.name.startswith('LICENSE.')
                if package not in included and relative not in previous_files and not license_file:
                    continue
                with archive.open(entry) as stream:
                    content = stream.read()
                if module == PION and pion_sources.get(relative) != hashlib.sha256(content).hexdigest():
                    raise ValueError(f'Pion archive source disagrees with the tagged upstream commit: {relative}')
                target = (vendor / module).joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open('xb') as stream:
                    stream.write(content)
                if relative.suffix == '.go' and package in included:
                    imported.add(package)

        block = f'# {module} {version}\n## explicit; go {minimum_go}\n'
        block += ''.join(module + ('/' + package if package else '') + '\n' for package in sorted(imported))
        if module in package_blocks:
            blocks[package_blocks[module]] = block
        else:
            blocks.append(block)

    (vendor / 'modules.txt').write_bytes(''.join(blocks).encode('utf-8'))


def rewrite_go_mod_files(source, output, active, go, environment):
    paths = ('app/go.mod', 'core/go.mod', 'extras/go.mod') if source.name == 'hysteria' else ('go.mod',)
    current = {relative: (source / relative).read_text(encoding='utf-8') for relative in paths}
    targets = {relative: {module for module in active if re.search(rf'(?m)^\s*{re.escape(module)}\s+v', text)}
               for relative, text in current.items()}
    if source.name == 'hysteria':
        targets[paths[0]] |= active - set.union(*targets.values())
    for relative, modules in targets.items():
        args = [f'-require={module}@{MODULES[module]["version"]}' for module in sorted(modules)]
        subprocess.run([str(go), 'mod', 'edit', *args, str(output / relative)], env=environment, check=True)
        sum_file = Path(relative).with_suffix('.sum')
        sums = set((source / sum_file).read_text(encoding='utf-8').splitlines())
        for module in sorted(modules):
            info = MODULES[module]
            version = info['version']
            sums.add(f'{module} {version} {info["sum"]}')
            sums.add(f'{module} {version}/go.mod {info["goModSum"]}')
        (output / sum_file).write_bytes(('\n'.join(sorted(sums)) + '\n').encode('utf-8'))


def prepare_engine(engine, staged, archives, pion_sources, go, environment):
    source_parent = 'transport' if engine == 'client-api-udp' else 'third_party'
    source = REPO / source_parent / engine
    target = staged / engine
    active = ENGINES[engine]
    excluded = set(PIN['hysteriaExcludedSources']) if engine == 'hysteria' else set()
    engine_pin = ENGINE_PINS[engine]
    if tree_fingerprint(source, excluded) != engine_pin['baseTree']:
        raise ValueError(f'Reviewed source bytes changed: {source}')
    omitted = excluded | {'vendor/modules.txt'} | {'vendor/' + module for module in active}

    def excluded_entries(directory, names):
        parent = Path(directory).relative_to(source)
        return [name for name in names if (parent / name).as_posix() in omitted]

    shutil.copytree(source, target, ignore=excluded_entries)
    rewrite_vendor(source, target, active, archives, pion_sources)
    rewrite_go_mod_files(source, target, active, go, environment)
    for relative, expected in engine_pin['files'].items():
        path = target / relative
        if [path.stat().st_size, sha256_file(path)] != expected:
            raise ValueError(f'Prepared module file differs from its pin: {path}')
    fingerprint = tree_fingerprint(target, excluded)
    if fingerprint != engine_pin['stageTree']:
        raise ValueError(f'Prepared tree differs from its pin: {target}: {fingerprint}')
    print(f'{engine}: {fingerprint[0]} source entries SHA-256 {fingerprint[1]}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=OUT / 'windows-engine-security',
                        help='Directory under the checkout out directory for new staged inputs.')
    parser.add_argument('--go', type=Path, default=OUT / 'toolchains/go1.26.12-windows-amd64/go/bin/go.exe',
                        help='Path to the pinned Windows Go compiler.')
    parser.add_argument('--engine', choices=('all', 'xray', 'client-api-udp'), default='all',
                        help='Prepare the three protocol engines, Xray, or the Client API UDP helper.')
    args = parser.parse_args()
    if args.engine == 'client-api-udp':
        helper_record = REPO / 'packaging/client-api-udp-windows-security/staging-inputs.json'
        helper = json.loads(helper_record.read_text(encoding='utf-8'))
        if helper['modules'] != {module: MODULES[module] for module in NET_MODULES}:
            parser.error('Client API UDP stage and Windows module pins differ')
        ENGINE_PINS['client-api-udp'] = helper
        engines = ('client-api-udp',)
    elif args.engine == 'xray':
        engines = ('xray-core',)
    else:
        engines = ('amneziawg-windows', 'xray-core', 'hysteria')
    output = args.output.resolve()
    if not output.is_relative_to(OUT.resolve()) or output == OUT.resolve() or output.drive.casefold() == 'w:':
        parser.error('Output must be a child directory of checkout out')
    go = args.go.resolve(strict=True)
    if sha256_file(go) != PIN['goExeSha256']:
        parser.error(f'Expected the pinned Windows compiler for {PIN["goVersion"]}')
    final_sources = output / 'source'
    if final_sources.exists():
        if final_sources.resolve() != final_sources:
            parser.error(f'Prepared source path must be a plain directory: {final_sources}')
        for engine in engines:
            excluded = PIN['hysteriaExcludedSources'] if engine == 'hysteria' else ()
            if tree_fingerprint(final_sources / engine, excluded) != ENGINE_PINS[engine]['stageTree']:
                parser.error(f'Prepared source no longer matches its pin: {final_sources / engine}')
        print(f'Pinned Windows source stages ready at {final_sources}')
        return
    output.mkdir(parents=True, exist_ok=True)
    archives, pion_sources = download_archives(output / 'module-archives',
                                               set().union(*(ENGINES[engine] for engine in engines)))
    with tempfile.TemporaryDirectory(prefix='.stage-', dir=output) as temp:
        temporary = Path(temp)
        staged = temporary / 'source'
        staged.mkdir()
        telemetry = temporary / 'telemetry'
        telemetry.mkdir()
        (telemetry / 'mode').write_text('off', encoding='ascii')
        environment = dict(os.environ, GOENV='off', GOFLAGS='', GOTOOLCHAIN='local', GOWORK='off',
                           GOPROXY='off', GOSUMDB='off', GOTELEMETRYDIR=str(telemetry),
                           GOPATH=str(temporary / 'gopath'), GOMODCACHE=str(temporary / 'modules'))
        for engine in engines:
            prepare_engine(engine, staged, archives, pion_sources, go, environment)
        staged.rename(final_sources)
    print(f'Pinned Windows source stages ready at {final_sources}')


if __name__ == '__main__':
    main()
