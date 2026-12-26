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
import preview_provenance as provenance

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = '1.100.1'
TARGET = 'x86_64-pc-windows-msvc'
BINARIES = ('marshal.exe', 'marshal-desktop.exe', 'marshal-system.exe')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_unprovisioned_environment(environment):
    """This preview workflow has no owner-approved paired finalization step."""
    if any(name.upper().startswith('MARSHAL_PAIRING_') for name in environment):
        raise ValueError('paired preview packaging is unsupported; remove pairing build inputs and use the separately authorized owner review/signing workflow')


def source_files():
    files = []
    for folder in ('apps', 'crates', 'scripts', '.github', '.cargo', 'docs', 'third-party', 'resources'):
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
                 'LICENSE-MIT', 'LICENSE-APACHE', 'THIRD_PARTY_NOTICES.md', '.gitignore'))
    return sorted(set(files))


def pe_info(path):
    from pe_structure import parse_pe, imports, MAX_IMAGE
    if not 64 <= path.stat().st_size <= MAX_IMAGE:
        raise ValueError('require bounded DOS/PE image')
    with path.open('rb') as source:
        data = source.read(MAX_IMAGE + 1)
    parsed = parse_pe(data)
    expected = b'MSHPAIR1' + struct.pack('<I', 1) + bytes(1012)
    if parsed['record'] != expected:
        raise ValueError('preview executable is paired or has an invalid public record; owner-controlled finalization is required')
    return {'machine': 'AMD64', 'format': 'PE32+', 'imports': imports(data, parsed)}


def archive_bytes(files, destination):
    with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_STORED) as output:
        for name, path in sorted(files.items()):
            info = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            output.writestr(info, path.read_bytes())


def verify(directory):
    from package_profile import json_read, payload_names, profile, relative_name, safe_path, tree_files
    directory = Path(directory).absolute()
    policy = profile()
    payload = payload_names()
    archive_name = policy['archive']
    manifest = json_read(safe_path(directory, 'artifact-manifest.json'))
    fields = {'schema_version', 'package_profile', 'version', 'target', 'toolchain_label', 'rust_version',
              'unsigned', 'helper_privileged_actions', 'reproducibility', 'source_identity',
              'build_evidence_sha256', 'archive', 'executables', 'files'}
    if (type(manifest) is not dict or set(manifest) != fields
            or type(manifest['schema_version']) is not int or manifest['schema_version'] != 1
            or manifest['target'] != TARGET or manifest['unsigned'] is not True
            or type(manifest['files']) is not dict or set(manifest['executables']) != set(BINARIES)):
        raise ValueError('unapproved manifest schema/category')
    for name in manifest['files']:
        relative_name(name)
    if manifest.get('package_profile') != policy['profile'] or manifest.get('archive') != archive_name:
        raise ValueError('independent preview profile identity mismatch')
    if set(manifest['files']) != payload:
        raise ValueError('independent preview profile file membership mismatch')
    expected = payload | {'artifact-manifest.json', 'SHA256SUMS', archive_name}
    if tree_files(directory) != expected:
        raise ValueError('independent preview profile directory membership mismatch')
    catalog = safe_path(directory, 'third-party/dependency-notices.json')
    if sha(catalog) != policy['notice_catalog_sha256']:
        raise ValueError('notice catalog differs from fixed versioned profile')
    for item in json_read(catalog):
        for name in item['notices']:
            relative_name(name)
            if name not in policy['notice_files']:
                raise ValueError('unexpected notice category/path')
    for name, record in manifest['files'].items():
        path = safe_path(directory, name)
        if type(record['bytes']) is not int or path.stat().st_size != record['bytes'] or sha(path) != record['sha256']:
            raise ValueError('manifest content mismatch ' + name)
    for name in BINARIES:
        if pe_info(safe_path(directory, name)) != manifest['executables'][name]:
            raise ValueError('executable metadata mismatch ' + name)
    if sha(safe_path(directory, 'source-snapshot.json')) != manifest['source_identity'] or sha(safe_path(directory, 'build-evidence.json')) != manifest['build_evidence_sha256']:
        raise ValueError('source/build evidence identity mismatch')
    if manifest['reproducibility'] != provenance.CLAIM:
        raise ValueError('unexpected preview reproducibility claim')
    provenance.validate_pair(json_read(safe_path(directory, 'build-evidence.json')),
                             json_read(safe_path(directory, 'source-snapshot.json')),
                             {name: manifest['files'][name] for name in BINARIES})
    with zipfile.ZipFile(safe_path(directory, archive_name)) as archive:
        names = archive.namelist()
        if names != sorted(payload) or len({name.casefold() for name in names}) != len(names):
            raise ValueError('archive exact membership/uniqueness mismatch')
        for entry in archive.infolist():
            relative_name(entry.filename)
            if entry.file_size != manifest['files'][entry.filename]['bytes'] or (entry.external_attr >> 16) & 0o170000 not in (0, 0o100000):
                raise ValueError('nonregular or incorrectly sized archive member')
            if archive.read(entry) != safe_path(directory, entry.filename).read_bytes():
                raise ValueError('archive content mismatch ' + entry.filename)
    checksums = {}
    for line in safe_path(directory, 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        if '  ' not in line:
            raise ValueError('invalid checksum line')
        digest, name = line.split('  ', 1)
        relative_name(name)
        if name in checksums or len(digest) != 64 or any(ch not in '0123456789abcdef' for ch in digest):
            raise ValueError('duplicate or invalid checksum entry')
        checksums[name] = digest
    if set(checksums) != payload | {'artifact-manifest.json', archive_name}:
        raise ValueError('complete unique checksum membership required')
    for name, digest in checksums.items():
        if sha(safe_path(directory, name)) != digest:
            raise ValueError('checksum content mismatch ' + name)
    print(f'VERIFIED profile={policy["profile"]} files={len(payload)} exact membership, ZIP and SHA256SUMS')


def create_package(destination, image_dir, source_root, sources, build_record):
    from package_profile import profile, payload_names, safe_path, json_read
    import shutil
    policy = profile()
    catalog = safe_path(source_root, 'third-party/dependency-notices.json')
    if sha(catalog) != policy['notice_catalog_sha256']:
        raise ValueError('notice catalog requires new reviewed preview profile')
    for item in json_read(catalog):
        for name in item['notices']:
            if name not in policy['notice_files']:
                raise ValueError('unexpected notice path')
            safe_path(source_root, name)
    # All path/profile validation precedes collection.
    sources_to_copy = {}
    for name in payload_names() - {'source-snapshot.json', 'build-evidence.json'}:
        sources_to_copy[name] = safe_path(image_dir if name in BINARIES else source_root, name)
    for name in BINARIES:
        pe_info(sources_to_copy[name])
    from package_profile import no_redirect
    no_redirect(destination)
    destination.mkdir(parents=True, exist_ok=False)
    files = {}
    for name, path in sources_to_copy.items():
        out = safe_path(destination, name, existing=False)
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, out)
        files[name] = out
    for name, value in [('source-snapshot.json', sources), ('build-evidence.json', build_record)]:
        out = safe_path(destination, name, existing=False)
        out.write_text(json.dumps(value, sort_keys=True, indent=2) + chr(10), encoding='utf-8')
        files[name] = out
    manifest = {'schema_version': 1, 'package_profile': policy['profile'], 'version': '0.1.0',
                'target': TARGET, 'toolchain_label': TOOLCHAIN, 'rust_version': '1.88',
                'unsigned': True, 'helper_privileged_actions': 'unavailable in default build',
                'reproducibility': provenance.CLAIM,
                'source_identity': sha(files['source-snapshot.json']), 'build_evidence_sha256': sha(files['build-evidence.json']),
                'archive': policy['archive'], 'executables': {name: pe_info(files[name]) for name in BINARIES},
                'files': {name: {'bytes': path.stat().st_size, 'sha256': sha(path)} for name, path in sorted(files.items())}}
    out = safe_path(destination, 'artifact-manifest.json', existing=False)
    out.write_text(json.dumps(manifest, sort_keys=True, indent=2) + chr(10), encoding='utf-8')
    archive_bytes(files, safe_path(destination, policy['archive'], existing=False))
    checksum_files = dict(files)
    checksum_files['artifact-manifest.json'] = out
    checksum_files[policy['archive']] = safe_path(destination, policy['archive'])
    sums = ''.join(sha(path) + '  ' + name + chr(10) for name, path in sorted(checksum_files.items()))
    safe_path(destination, 'SHA256SUMS', existing=False).write_text(sums, encoding='utf-8')
    verify(destination)


def run_preview(builder, destination, second=False):
    label = provenance.LABELS[int(second)]
    builder.run(label, provenance.ARGS, build=True)
    if second:
        bundle, sources, images = provenance.compare(builder.base, BINARIES)
        create_package(destination, images, builder.source, sources, bundle)


def main():
    from build_control import ControlledBuild, BASE
    from package_profile import no_redirect
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', type=Path)
    parser.add_argument('--output', type=Path, default=BASE / 'preview-package')
    parser.add_argument('--build-dir', type=Path, default=BASE / 'preview-control')
    args = parser.parse_args()
    if args.verify:
        verify(args.verify.absolute())
        return
    require_unprovisioned_environment(os.environ)
    destination, base = args.output.absolute(), args.build_dir.absolute()
    for path in (destination, base):
        no_redirect(path)
        if '..' in path.parts or not path.is_relative_to(ROOT / 'target') or path.exists():
            raise ValueError('fresh output/build directory under workspace target is required')
    builder = ControlledBuild(base, setup=True)
    builder.cache()
    run_preview(builder, destination)
    run_preview(builder, destination, second=True)


if __name__ == '__main__':
    main()
