"""Controlled local Windows build inputs. Evidence is local and unattested.

No parent build flags, wrappers, Cargo homes or executable overrides are accepted.
Tool discovery is restricted to installed Rust/MSVC/SDK directories, recorded by
absolute path, version query and SHA-256. No tools are installed or downloaded.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import stat
import sys
import threading
import time
import zipfile

from package_profile import no_redirect, safe_path, tree_files

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'target/pairing-local/control'
TARGET = 'x86_64-pc-windows-msvc'
TOOLCHAIN = '1.100.1'
TOP = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'deny.toml', 'README.md',
       'SECURITY.md', 'CONTRIBUTING.md', 'LICENSE-MIT', 'LICENSE-APACHE', 'THIRD_PARTY_NOTICES.md', '.gitignore')
FOLDERS = ('apps', 'crates', 'scripts', '.github', '.cargo', 'resources', 'third-party')
CONFIG_SHA256 = '9411b5e1176cef3d78fa54245141e708ea1853866192d7d1c0d638f53cce06eb'


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def reject_overrides(parent):
    exact = {'RUSTC', 'RUSTDOC', 'RUSTFLAGS', 'RUSTDOCFLAGS', 'RUSTUP_TOOLCHAIN', 'RUSTC_WRAPPER',
             'RUSTC_WORKSPACE_WRAPPER', 'CLIPPY_ARGS', 'MARSHAL_RC', 'CC', 'CXX', 'AR', 'CL', '_CL_',
             'LINK', '_LINK_', 'INCLUDE', 'LIB', 'LIBPATH', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS',
             'LDFLAGS', 'RC', 'RCFLAGS', 'LD', 'RANLIB', 'CMAKE_TOOLCHAIN_FILE', 'HOST_CC', 'HOST_CXX', 'HOST_AR',
             'MARSHAL_CONTROLLED_BUILD'}
    prefixes = ('CARGO_', 'RUSTC_', 'RUSTDOC_', 'MARSHAL_PAIRING_', 'CC_', 'CXX_', 'AR_',
                'CFLAGS_', 'CXXFLAGS_', 'CPPFLAGS_', 'LDFLAGS_', 'BINDGEN_', 'CMAKE_', 'CRATE_CC_', 'RUSTUP_')
    for name in parent:
        upper = name.upper()
        if upper == 'CARGO_NET_OFFLINE' and parent[name] == 'true':
            continue  # Identical to the mandatory child policy. Never forwarded.
        if upper in exact or upper.startswith(prefixes):
            # Values can contain credentials. Report names only.
            raise ValueError('unsupported parent build override ' + name)


def snapshot(root):
    paths = set(TOP)
    for folder in FOLDERS:
        for name in tree_files(root / folder):
            if '__pycache__' not in name.split('/'):
                paths.add(folder + '/' + name)
    for path in (root / 'docs').rglob('*.md'):
        if path.name in ('PAIRING_TARGETED_REMEDIATION_REPORT.md', 'TASK_LEDGER.md',
                          'PAIRING_BUILD_PROVENANCE_REMEDIATION_REPORT.md'):
            continue  # Post-validation reports are inventoried separately, never compiler/package inputs.
        if any(part.endswith('evidence-20261222') for part in path.parts):
            continue
        no_redirect(path)
        paths.add(path.relative_to(root).as_posix())
    return {name: {'bytes': safe_path(root, name).stat().st_size, 'sha256': sha(safe_path(root, name))}
            for name in sorted(paths)}


def inventory_bytes(inventory):
    # Stable UTF-8/LF even when the Windows default text writer uses CRLF.
    return json.dumps(inventory, sort_keys=True, indent=2).encode('utf-8')


def sealed_archive(root, inventory, directory):
    """Content-addressed read-only archive. No ACL or security-state changes."""
    temporary = directory / 'source-inputs.zip.tmp'
    with zipfile.ZipFile(temporary, 'w', compression=zipfile.ZIP_DEFLATED) as output:
        for name in sorted(inventory):
            entry = zipfile.ZipInfo(name, (2024, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o100444 << 16
            output.writestr(entry, safe_path(root, name).read_bytes())
    destination = directory / ('source-' + sha(temporary) + '.zip')
    temporary.rename(destination)
    destination.chmod(stat.S_IREAD)
    for name in inventory:
        safe_path(root, name).chmod(stat.S_IREAD)
    return destination


def checked_configs(root):
    for parent in root.parents:
        for name in ('config', 'config.toml'):
            path = parent / '.cargo' / name
            if path.exists():
                if parent == ROOT and name == 'config.toml' and sha(path) == CONFIG_SHA256:
                    continue
                raise ValueError('external ancestor Cargo configuration is unsupported ' + str(path))
    config = root / '.cargo/config.toml'
    if (root / '.cargo/config').exists() or sha(config) != CONFIG_SHA256:
        raise ValueError('workspace Cargo configuration requires explicit build-policy review')


def input_tree(directory):
    """Check every directory entry once without repeatedly rewalking its ancestors."""
    no_redirect(directory)
    pending = [directory]
    result = {}
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                    raise ValueError('redirected external compiler/dependency input ' + entry.path)
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    result[entry.path] = {'bytes': info.st_size, 'sha256': sha(Path(entry.path))}
                else:
                    raise ValueError('nonregular compiler/dependency input ' + entry.path)
    return result


def discover_tools():
    rust = Path.home() / f'.rustup/toolchains/{TOOLCHAIN}-{TARGET}/bin'
    program = Path('C:/Program Files (x86)')
    vswhere = program / 'Microsoft Visual Studio/Installer/vswhere.exe'
    system = {name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR') if name in os.environ}
    candidates = []
    if vswhere.is_file():
        found = subprocess.run([str(vswhere), '-latest', '-products', '*', '-property', 'installationPath'],
                               env=system, capture_output=True, check=False)
        if found.returncode == 0 and found.stdout.strip():
            candidates.extend(Path(found.stdout.decode().strip()).glob('VC/Tools/MSVC/*'))
    if not candidates:
        for folder in (program / 'Microsoft Visual Studio', Path('C:/Program Files/Microsoft Visual Studio')):
            candidates.extend(folder.glob('*/BuildTools/VC/Tools/MSVC/*'))
    if not candidates:
        raise ValueError('installed MSVC tools not found')
    msvc = sorted(candidates)[-1]
    sdk = program / 'Windows Kits/10'
    versions = sorted(path.name for path in (sdk / 'Lib').iterdir() if path.is_dir())
    if not versions:
        raise ValueError('installed Windows SDK not found')
    version = versions[-1]
    tools = {name: rust / (name + '.exe') for name in ('cargo', 'rustc', 'rustdoc', 'rustfmt', 'cargo-fmt', 'cargo-clippy', 'clippy-driver')}
    tools.update({name: msvc / f'bin/Hostx64/x64/{name}.exe' for name in ('cl', 'link', 'lib')})
    tools['rc'] = sdk / f'bin/{version}/x64/rc.exe'
    tools['python'] = Path(sys.executable).resolve()
    for path in tools.values():
        no_redirect(path)
        if not path.is_file():
            raise ValueError('missing installed build tool ' + str(path))
    return tools, msvc, sdk, version


def environment(base, tools, msvc, sdk, version):
    systemroot = os.environ.get('SYSTEMROOT', 'C:/Windows')
    result = {key: value for key, value in os.environ.items() if key.upper() in
              ('SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC', 'PATHEXT', 'OS', 'PROCESSOR_ARCHITECTURE', 'NUMBER_OF_PROCESSORS')}
    result.update({
        'PATH': os.pathsep.join(map(str, (tools['cargo'].parent, tools['cl'].parent, tools['rc'].parent, Path(systemroot) / 'System32'))),
        'CARGO_HOME': str(base / 'cargo-home'), 'CARGO_TARGET_DIR': str(base / 'build'),
        'CARGO_BUILD_TARGET': TARGET, 'CARGO_NET_OFFLINE': 'true', 'CARGO_CACHE_AUTO_CLEAN_FREQUENCY': 'never',
        'CARGO_ENCODED_RUSTFLAGS': '', 'RUSTDOCFLAGS': '',
        'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER': str(tools['link']),
        'RUSTC': str(tools['rustc']), 'RUSTDOC': str(tools['rustdoc']), 'MARSHAL_RC': str(tools['rc']),
        'MARSHAL_CONTROLLED_BUILD': '1',
        'CC': str(tools['cl']), 'CXX': str(tools['cl']), 'AR': str(tools['lib']),
        'CFLAGS': '', 'CXXFLAGS': '', 'CPPFLAGS': '',
        'LIB': os.pathsep.join(map(str, (msvc / 'lib/x64', sdk / f'Lib/{version}/ucrt/x64', sdk / f'Lib/{version}/um/x64'))),
        'INCLUDE': os.pathsep.join(map(str, (msvc / 'include', sdk / f'Include/{version}/ucrt', sdk / f'Include/{version}/shared', sdk / f'Include/{version}/um'))),
        'TEMP': str(base / 'tmp'), 'TMP': str(base / 'tmp'), 'PYTHONDONTWRITEBYTECODE': '1',
    })
    return result


class ControlledBuild:
    def __init__(self, base=BASE, setup=False):
        reject_overrides(os.environ)
        self.base = Path(base).absolute()
        if '..' in self.base.parts or not self.base.is_relative_to(ROOT / 'target'):
            raise ValueError('build evidence must stay under workspace target')
        no_redirect(self.base)
        self.base.mkdir(parents=True, exist_ok=True)
        (self.base / 'tmp').mkdir(exist_ok=True)
        (self.base / 'logs').mkdir(exist_ok=True)
        checked_configs(ROOT)
        self.tools, self.msvc, self.sdk, self.sdk_version = discover_tools()
        self.env = environment(self.base, self.tools, self.msvc, self.sdk, self.sdk_version)
        self.source = self.base / 'source'
        if setup:
            if self.source.exists():
                raise ValueError('fresh controlled source snapshot required')
            initial = snapshot(ROOT)
            for name in initial:
                destination = safe_path(self.source, name, existing=False)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(safe_path(ROOT, name), destination)
            if snapshot(ROOT) != initial or snapshot(self.source) != initial:
                raise ValueError('source path set or bytes changed while staging')
            (self.base / 'source-inputs.json').write_bytes(inventory_bytes(initial))
            archive = sealed_archive(self.source, initial, self.base)
            (self.base / 'source-seal.json').write_text(json.dumps({
                'archive': str(archive), 'sha256': sha(archive),
                'inventory_sha256': sha(self.base / 'source-inputs.json'),
                'protection': 'read-only file attributes and content addressing; no independent attestation or ACL immutability'
            }, indent=2), encoding='utf-8')
        if not self.source.is_dir():
            raise ValueError('run setup to create the controlled source snapshot')
        checked_configs(self.source)
        home = self.base / 'cargo-home'
        home.mkdir(exist_ok=True)
        for name in ('config', 'config.toml', 'credentials', 'credentials.toml'):
            if (home / name).exists():
                raise ValueError('isolated Cargo home contains unexpected configuration/credentials')
        self.identity = self.identities()
        if f'release: {TOOLCHAIN}' not in self.identity['rustc']['version_output'] or f'host: {TARGET}' not in self.identity['rustc']['version_output']:
            raise ValueError('selected rustc release/host differs from controlled policy')

    def cache(self):
        destination = self.base / 'cargo-home/registry'
        if destination.exists():
            return
        # Existing public cache only. No user config, token or credentials copied.
        source = Path.home() / '.cargo/registry'
        if not source.is_dir():
            source = ROOT / 'target/pairing-final-20261222/cargo-home/registry'
        destination.mkdir(parents=True)
        # Let locked offline Cargo extract the registry sources in this new home.
        for name in ('cache', 'index'):
            shutil.copytree(source / name, destination / name)

    def identities(self):
        result = {}
        for name, path in self.tools.items():
            args = ['-vV'] if name == 'rustc' else (['--version'] if name in ('cargo', 'rustdoc', 'rustfmt', 'cargo-fmt', 'cargo-clippy', 'clippy-driver', 'python') else ['/?'])
            output = subprocess.run([str(path), *args], env=self.env, capture_output=True, check=False)
            data = output.stdout + output.stderr
            result[name] = {'path': str(path), 'bytes': path.stat().st_size, 'sha256': sha(path),
                            'version_command': [str(path), *args], 'version_exit': output.returncode,
                            'version_output': data.decode('utf-8', errors='replace')[:4096],
                            'version_output_sha256': hashlib.sha256(data).hexdigest()}
        return result

    def metadata_command(self):
        return [str(self.tools['cargo']), 'metadata', '--locked', '--offline', '--format-version', '1', '--filter-platform', TARGET]

    def dependency_inputs(self, child):
        command = self.metadata_command()
        output = subprocess.check_output(command, cwd=self.source, env=child)
        metadata = json.loads(output)
        result = {}
        roots = {str(Path(item['manifest_path']).parent) for item in metadata['packages'] if item.get('source')}
        for root in sorted(roots):
            directory = Path(root)
            result.update(input_tree(directory))
        # Include compiler support libraries/headers, SDK link inputs and Rust std.
        support = [self.tools['rustc'].parent.parent / f'lib/rustlib/{TARGET}/lib',
                   self.tools['rustc'].parent, self.tools['cl'].parent, self.tools['rc'].parent,
                   self.msvc / 'include', self.msvc / 'lib/x64',
                   self.sdk / f'Include/{self.sdk_version}', self.sdk / f'Lib/{self.sdk_version}/um/x64',
                   self.sdk / f'Lib/{self.sdk_version}/ucrt/x64']
        for directory in support:
            result.update(input_tree(directory))
        return result, metadata

    def run(self, label, arguments, tool='cargo', extra=None, build=False):
        for name in ('config', 'config.toml', 'credentials', 'credentials.toml'):
            if (self.base / 'cargo-home' / name).exists():
                raise ValueError('unexpected isolated Cargo configuration/credentials')
        baseline = json.loads((self.base / 'source-inputs.json').read_text(encoding='utf-8'))
        if snapshot(ROOT) != baseline or snapshot(self.source) != baseline:
            raise ValueError('reviewed source path set/bytes changed; restage a fresh build')
        seal = json.loads((self.base / 'source-seal.json').read_text(encoding='utf-8'))
        if sha(Path(seal['archive'])) != seal['sha256'] or sha(self.base / 'source-inputs.json') != seal['inventory_sha256']:
            raise ValueError('sealed source archive or inventory changed')
        checked_configs(ROOT)
        checked_configs(self.source)
        child = dict(self.env)
        if extra:
            allowed = {'MARSHAL_PAIRING_PUBLIC_KEY', 'MARSHAL_PAIRING_RELEASE', 'MARSHAL_TEST_IMAGE_DIR',
                       'CARGO_TARGET_DIR', 'RUSTC_WORKSPACE_WRAPPER', 'CLIPPY_ARGS'}
            if set(extra) - allowed:
                raise ValueError('unsupported internal validation overrides')
            child.update(extra)
        if label in ('preview-release', 'preview-repeat'):
            child.update(preview_environment(self.base, label))
            target = Path(child['CARGO_TARGET_DIR'])
            no_redirect(target)
            target.mkdir(exist_ok=False)
        dependencies, metadata = self.dependency_inputs(child) if build else ({}, {})
        stamp = str(time.time_ns())
        log = self.base / f'logs/{label}-{stamp}.log'
        effective_arguments = list(map(str, arguments))
        if tool == 'cargo' and effective_arguments and effective_arguments[0] in ('build', 'test', 'check'):
            effective_arguments.insert(1, '-vv')
        command = [str(self.tools[tool]), *effective_arguments]
        print(label + ' -> ' + str(log), flush=True)
        started = time.monotonic()
        changed = []
        stop = threading.Event()
        def monitor():
            while not stop.wait(1):
                try:
                    if snapshot(ROOT) != baseline or snapshot(self.source) != baseline:
                        changed.append('source bytes or path set changed during execution')
                        return
                except (OSError, ValueError) as error:
                    changed.append(str(error))
                    return
        watcher = threading.Thread(target=monitor, daemon=True)
        watcher.start()
        try:
            with log.open('xb') as destination:
                process = subprocess.run(command, cwd=self.source, env=child, stdout=destination, stderr=subprocess.STDOUT, check=False)
        finally:
            stop.set()
            watcher.join()
        unchanged = snapshot(ROOT) == baseline and snapshot(self.source) == baseline
        unchanged = unchanged and all(not (self.base / 'cargo-home' / name).exists()
            for name in ('config', 'config.toml', 'credentials', 'credentials.toml'))
        deps_after, after_metadata = self.dependency_inputs(child) if build else ({}, {})
        unchanged = unchanged and metadata == after_metadata
        tools_after = {name: sha(path) for name, path in self.tools.items()}
        unchanged = unchanged and not changed and dependencies == deps_after and all(tools_after[name] == item['sha256'] for name, item in self.identity.items())
        record = {'label': label, 'command': command, 'cwd': str(self.source), 'exit_code': process.returncode,
                  'seconds': round(time.monotonic()-started, 3), 'log': str(log), 'log_bytes': log.stat().st_size,
                  'log_sha256': sha(log), 'inputs_unchanged': unchanged, 'environment': child,
                  'tools': self.identity, 'cargo_configuration': baseline['.cargo/config.toml'],
                  'source_snapshot_sha256': sha(self.base / 'source-inputs.json'),
                  'source_seal': seal, 'monitor_events': changed,
                  'assurance': 'local sequential consistency evidence, independently unattested'}
        if arguments and arguments[0] == 'build':
            profile = 'release' if '--release' in arguments else 'debug'
            output_directory = Path(child['CARGO_TARGET_DIR']) / TARGET / profile
            record['outputs'] = {str(path): {'bytes': path.stat().st_size, 'sha256': sha(path)}
                for name in ('marshal.exe', 'marshal-desktop.exe', 'marshal-system.exe')
                if (path := output_directory / name).is_file()}
        if build:
            # Concurrent steps can observe the same Windows clock tick. Bind the
            # inventory to the command and never overwrite another run's data.
            deps = self.base / f'dependencies-{label}-{stamp}.json'
            record['metadata_command'] = self.metadata_command()
            if label in ('preview-release', 'preview-repeat'):
                generated = output_directory / 'build'
                record['generated'] = {
                    p.relative_to(generated).as_posix(): sha(p)
                    for p in sorted(generated.rglob('*')) if p.is_file() and 'out' in p.parts
                    and (p.name in ('marshal.rc', 'marshal.res') or p.name.endswith('bindings.rs'))}
            with deps.open('x', encoding='utf-8') as stream:
                json.dump({'inputs': dependencies, 'metadata': metadata}, stream, indent=2)
            record['dependency_evidence'] = {'path': str(deps), 'sha256': sha(deps)}
        result = self.base / f'logs/{label}-{stamp}.json'
        with result.open('x', encoding='utf-8') as stream:
            json.dump(record, stream, indent=2)
        with (self.base / 'results.jsonl').open('a', encoding='utf-8') as output:
            output.write(json.dumps({'record': str(result), 'sha256': sha(result), 'label': label,
                                    'exit_code': process.returncode, 'inputs_unchanged': unchanged}) + chr(10))
        print(log.read_text(encoding='utf-8', errors='replace')[-9000:], flush=True)
        if process.returncode or not unchanged:
            raise RuntimeError(f'{label} failed exit={process.returncode}, inputs_unchanged={unchanged}; see {log}')
        return record


def preview_environment(base, label):
    targets = [base / 'preview-build', base / 'repeat-build']
    flags = ['-Clink-arg=/Brepro', '-Clink-arg=/INCREMENTAL:NO',
             '--remap-path-prefix=' + str(base / 'source') + '=/marshal/src',
             '--remap-path-prefix=' + str(base / 'cargo-home') + '=/marshal/cargo']
    flags.extend('--remap-path-prefix=' + str(path) + '=/marshal/out' for path in targets)
    return {'CARGO_TARGET_DIR': str(targets[int(label == 'preview-repeat')]),
            'CARGO_ENCODED_RUSTFLAGS': chr(31).join(flags), 'CARGO_INCREMENTAL': '0',
            'CARGO_BUILD_JOBS': '4'}
