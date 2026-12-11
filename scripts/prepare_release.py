"""Build and verify an unsigned, allowlisted Windows x64 release candidate.

Requires Python 3.10+, Rust 1.100.1 and MSVC/Windows SDK. No user roots are opened.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = '1.100.1'
TARGET = 'x86_64-pc-windows-msvc'
BINARIES = ('marshal.exe', 'marshal-desktop.exe', 'marshal-system.exe')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_files():
    files = []
    for folder in ('apps', 'crates', 'resources', 'scripts', '.github', '.cargo', 'docs', 'third-party'):
        for path in (ROOT / folder).rglob('*'):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(ROOT).as_posix()
            if folder == 'docs' and (path.suffix != '.md' or '-evidence/' in relative):
                continue
            if '__pycache__' in path.parts:
                continue
            files.append(path)
    files.extend(ROOT / name for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
                 'deny.toml', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md',
                 'LICENSE-MIT', 'LICENSE-APACHE', 'THIRD_PARTY_NOTICES.md', '.gitignore', '.gitattributes'))
    return sorted(set(files))


def pe_info(path):
    data = path.read_bytes()
    if data[:2] != b'MZ':
        raise ValueError(f'not a PE executable: {path}')
    pe = struct.unpack_from('<I', data, 60)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError(f'invalid PE signature: {path}')
    machine, sections = struct.unpack_from('<HH', data, pe + 4)
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    optional = pe + 24
    if machine != 0x8664 or struct.unpack_from('<H', data, optional)[0] != 0x20b:
        raise ValueError(f'expected AMD64 PE32+: {path}')
    table = optional + optional_size

    def offset(rva):
        for i in range(sections):
            size, address, raw_size, raw = struct.unpack_from('<IIII', data, table + i * 40 + 8)
            if address <= rva < address + max(size, raw_size):
                return raw + rva - address
        raise ValueError(f'RVA outside sections: {rva}')

    imports = []
    directory = struct.unpack_from('<I', data, optional + 120)[0]
    if directory:
        cursor = offset(directory)
        while any(data[cursor:cursor + 20]):
            name = offset(struct.unpack_from('<I', data, cursor + 12)[0])
            imports.append(data[name:data.index(0, name)].decode('ascii'))
            cursor += 20
    return {'machine': 'AMD64', 'format': 'PE32+', 'imports': sorted(imports)}


def archive_bytes(files, destination):
    with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_STORED) as output:
        for name, path in sorted(files.items()):
            info = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            output.writestr(info, path.read_bytes())


def verify(directory):
    manifest = json.loads((directory / 'artifact-manifest.json').read_text())
    expected = {'artifact-manifest.json', 'SHA256SUMS', manifest['archive']}
    expected.update(manifest['files'])
    actual = {p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file()}
    if actual != expected:
        raise ValueError(f'package allowlist differs: extra={actual - expected}, missing={expected - actual}')
    for name, record in manifest['files'].items():
        path = directory / name
        if path.stat().st_size != record['bytes'] or sha(path) != record['sha256']:
            raise ValueError(f'file mismatch: {name}')
    with zipfile.ZipFile(directory / manifest['archive']) as archive:
        if archive.namelist() != sorted(manifest['files']):
            raise ValueError('archive allowlist mismatch')
        for name in archive.namelist():
            if archive.read(name) != (directory / name).read_bytes():
                raise ValueError(f'archive payload mismatch: {name}')
    for line in (directory / 'SHA256SUMS').read_text().splitlines():
        digest, name = line.split('  ', 1)
        if sha(directory / name) != digest:
            raise ValueError(f'checksum mismatch: {name}')
    print(f'VERIFIED: {len(manifest["files"])} allowlisted files; ZIP, sizes and SHA-256 match')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', type=Path)
    parser.add_argument('--output', type=Path, default=ROOT / 'target/final-release-candidate')
    parser.add_argument('--build-dir', type=Path, default=ROOT / 'target/final-rc-build')
    args = parser.parse_args()
    if args.verify:
        verify(args.verify.resolve())
        return
    destination = args.output.resolve()
    if not destination.is_relative_to(ROOT / 'target'):
        raise ValueError('candidate output must stay under workspace target/')
    destination.mkdir(parents=True, exist_ok=False)
    build = args.build_dir.resolve()
    if not build.is_relative_to(ROOT / 'target'):
        raise ValueError('build directory must stay under workspace target/')
    if build.exists():
        raise ValueError('fresh build required: choose a fresh workspace; target/final-rc-build already exists')
    env = os.environ.copy()
    env['PATH'] = str(Path.home() / '.cargo/bin') + os.pathsep + env['PATH']
    cargo = str(Path.home() / '.cargo/bin/cargo.exe')
    sources = {p.relative_to(ROOT).as_posix(): {'bytes': p.stat().st_size, 'sha256': sha(p)} for p in source_files()}
    command = [cargo, '+' + TOOLCHAIN, 'build', '--workspace', '--bins', '--release', '--locked',
               '--target', TARGET, '--target-dir', str(build)]
    print('BUILD:', json.dumps(command), flush=True)
    subprocess.run(command, cwd=ROOT, env=env, check=True)
    if any(sha(ROOT / name) != record['sha256'] for name, record in sources.items()):
        raise ValueError('source changed during build; candidate identity is not valid')
    import shutil
    files = {}
    for name in BINARIES:
        source = build / TARGET / 'release' / name
        shutil.copyfile(source, destination / name)
        files[name] = destination / name
    for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'THIRD_PARTY_NOTICES.md', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md'):
        shutil.copyfile(ROOT / name, destination / name)
        files[name] = destination / name
    for name in ('BUILD_RELEASE.md', 'WINDOWS_SUPPORT.md', 'FILESYSTEM_THREAT_MODEL.md',
                 'JOURNAL_LIFECYCLE.md', 'IPC_OWNERSHIP.md', 'PRIVILEGE_BOUNDARIES.md',
                 'PACKAGE_SECURITY.md', 'BACKUP_RECOVERY.md', 'RUNTIME_INSTALLATION.md', 'RUNTIME_CATALOG_VERIFICATION.md'):
        relative = 'docs/' + name
        output = destination / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, output)
        files[relative] = output
    inventory = json.loads((ROOT / 'third-party/dependency-notices.json').read_text(encoding='utf-8-sig'))
    notices = {'third-party/dependency-notices.json'}
    notices.update(name for item in inventory for name in item['notices'])
    for name in sorted(notices):
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, output)
        files[name] = output
    source_manifest = destination / 'source-snapshot.json'
    source_manifest.write_text(json.dumps(sources, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    files[source_manifest.name] = source_manifest
    metadata = json.loads(subprocess.check_output([cargo, '+' + TOOLCHAIN, 'metadata', '--no-deps', '--locked', '--format-version', '1'], cwd=ROOT, env=env))
    versions = {p['name']: p['version'] for p in metadata['packages']}
    if set(versions.values()) != {'0.1.0'}:
        raise ValueError(f'unexpected workspace version: {versions}')
    minimums = {p['rust_version'] for p in metadata['packages']}
    if minimums != {'1.88'}:
        raise ValueError(f'workspace minimums differ: {minimums}')
    manifest = {'schema_version': 1, 'version': '0.1.0', 'target': TARGET, 'toolchain': TOOLCHAIN,
                'rust_version': '1.88',
                'unsigned': True, 'helper_privileged_actions': 'unavailable in default build',
                'runtime_prerequisites': ['Windows system DLLs/API sets',
                                          'Microsoft Visual C++ v14 x64 runtime (VCRUNTIME140.dll)',
                                          'Windows winsqlite3.dll and desktop OpenGL'],
                'reproducibility': 'deterministic packaging; compiler bit reproducibility unverified',
                'source_identity': sha(source_manifest), 'workspace_versions': versions,
                'archive': 'marshal-0.1.0-preview-windows-x64.zip',
                'executables': {name: pe_info(files[name]) for name in BINARIES},
                'files': {name: {'bytes': path.stat().st_size, 'sha256': sha(path)} for name, path in sorted(files.items())}}
    (destination / 'artifact-manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    archive_bytes(files, destination / manifest['archive'])
    checksum_files = dict(files)
    checksum_files['artifact-manifest.json'] = destination / 'artifact-manifest.json'
    checksum_files[manifest['archive']] = destination / manifest['archive']
    (destination / 'SHA256SUMS').write_text(''.join(f'{sha(path)}  {name}\n' for name, path in sorted(checksum_files.items())), encoding='utf-8')
    verify(destination)


if __name__ == '__main__':
    main()
