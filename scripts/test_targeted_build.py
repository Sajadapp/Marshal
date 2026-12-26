"""Safe build policy, PE, package and evidence regression tests.

Only disposable files and public bytes are used. No compiler or security API runs.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import tempfile
import unittest
import warnings
from unittest import mock
import zipfile

import build_control
import package_profile
import pe_fixtures
from pe_structure import parse_pe
import prepare_release
from pairing_review_contract import pe_record
from pairing_public_policy import PolicyError
from test_pairing_remediation import fixture


class BuildEnvironmentTests(unittest.TestCase):
    def test_same_clock_tick_preserves_both_evidence_records(self):
        # Stub the build process and inputs. Exercise the real evidence writer.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / 'logs').mkdir()
            baseline = {'.cargo/config.toml': {}}
            inventory = base / 'source-inputs.json'
            inventory.write_bytes(build_control.inventory_bytes(baseline))
            seal = dict(archive=str(inventory), sha256=build_control.sha(inventory),
                        inventory_sha256=build_control.sha(inventory))
            (base / 'source-seal.json').write_text(json.dumps(seal), encoding='utf-8')
            b = object.__new__(build_control.ControlledBuild)
            b.base = b.source = base
            b.env = {}
            b.tools = {'cargo': inventory}
            b.identity = {'cargo': {'sha256': seal['sha256']}}
            with (mock.patch.object(build_control, 'snapshot', return_value=baseline),
                  mock.patch.object(build_control, 'checked_configs'),
                  mock.patch.object(build_control.time, 'time_ns', return_value=42),
                  mock.patch.object(build_control.subprocess, 'run', return_value=mock.Mock(returncode=0)),
                  mock.patch.object(b, 'dependency_inputs', side_effect=lambda env: ({}, env))):
                runs = [b.run(label, ['check'], extra={'CARGO_TARGET_DIR': label}, build=True)
                        for label in ('first', 'second')]
                with self.assertRaises(FileExistsError):
                    b.run('first', ['check'], build=True)
            for record in runs:
                deps = record['dependency_evidence']
                path = Path(deps['path'])
                self.assertEqual(build_control.sha(path), deps['sha256'])
                self.assertEqual(json.loads(path.read_bytes())['metadata']['CARGO_TARGET_DIR'], record['label'])

    def test_escaping_build_directory_is_refused_before_creation(self):
        bad = build_control.ROOT / 'target' / '..' / 'must-never-create'
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(Path, 'mkdir', side_effect=AssertionError('no escaping writes')):
            with self.assertRaisesRegex(ValueError, 'build evidence must stay under workspace target'):
                build_control.ControlledBuild(bad)

    def test_external_ancestor_cargo_configuration_has_an_explicit_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'.cargo').mkdir()
            (root/'.cargo/config.toml').write_text('[build]\nrustflags=[]\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'external ancestor Cargo configuration is unsupported') as error:
                build_control.checked_configs(root/'project')
            self.assertIn(str(root/'.cargo/config.toml'), str(error.exception))

    def test_unexpected_overrides_are_rejected_before_any_build_or_write(self):
        names = ['RUSTC', 'rustc', 'RUSTDOC', 'RUSTFLAGS', 'RUSTDOCFLAGS', 'RUSTC_WRAPPER',
                 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_HOME', 'CARGO_BUILD_TARGET', 'CARGO_ENCODED_RUSTFLAGS',
                 'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER', 'CARGO_PROFILE_RELEASE_LTO',
                 'RUSTUP_TOOLCHAIN', 'RUSTUP_HOME', 'CC', 'CC_x86_64_pc_windows_msvc', 'CXX',
                 'AR', 'CL', '_CL_', 'LINK', '_LINK_', 'INCLUDE', 'LIB', 'LIBPATH', 'RC',
                 'MARSHAL_RC', 'MARSHAL_CONTROLLED_BUILD', 'CFLAGS', 'LDFLAGS', 'LD', 'RCFLAGS',
                 'BINDGEN_EXTRA_CLANG_ARGS', 'CMAKE_GENERATOR', 'MARSHAL_PAIRING_PUBLIC_KEY']
        for name in names:
            with self.subTest(name=name), mock.patch.dict(os.environ, {name:'secret-do-not-echo'}, clear=True), \
                    mock.patch.object(Path, 'mkdir', side_effect=AssertionError('must reject before writes')), \
                    mock.patch.object(build_control.subprocess, 'run', side_effect=AssertionError('must reject before execution')):
                with self.assertRaisesRegex(ValueError, 'unsupported parent build override') as error:
                    build_control.ControlledBuild()
                self.assertNotIn('secret-do-not-echo', str(error.exception))
        build_control.reject_overrides({'CARGO_NET_OFFLINE':'true'})
        with self.assertRaises(ValueError):
            build_control.reject_overrides({'CARGO_NET_OFFLINE':'false'})

    def test_child_environment_is_explicit_and_ignores_parent_path_and_secrets(self):
        tools = {name:Path('C:/selected') / (name+'.exe') for name in ('cargo','cl','rc','rustc','rustdoc','link','lib')}
        with mock.patch.dict(os.environ, {'SYSTEMROOT':'C:/Windows', 'PATH':'C:/untrusted',
                                         'TOKEN':'secret', 'HOME':'C:/unexpected', 'RUST_LOG':'debug'}, clear=True):
            child = build_control.environment(Path('C:/isolated'), tools, Path('C:/msvc'), Path('C:/sdk'), '1')
        for name in ('TOKEN','HOME','RUST_LOG'):
            self.assertNotIn(name, child)
        self.assertNotIn('untrusted', child['PATH'])
        self.assertEqual(child['RUSTC'], str(tools['rustc']))
        self.assertEqual(child['CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER'], str(tools['link']))
        self.assertEqual(child['CARGO_BUILD_TARGET'], build_control.TARGET)
        self.assertEqual(child['CARGO_ENCODED_RUSTFLAGS'], '')

    def test_inventory_reenumerates_added_removed_and_modified_inputs_and_seal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'source'
            root.mkdir()
            for name in build_control.TOP:
                (root/name).write_text('input', encoding='utf-8')
            for name in (*build_control.FOLDERS, 'docs'):
                (root/name).mkdir()
            before = build_control.snapshot(root)
            path = root/'crates/new.rs'
            path.write_text('new', encoding='utf-8')
            self.assertNotEqual(before, build_control.snapshot(root))
            added = build_control.snapshot(root)
            path.unlink()
            self.assertNotEqual(added, build_control.snapshot(root))
            (root/'Cargo.lock').write_text('changed', encoding='utf-8')
            self.assertNotEqual(before, build_control.snapshot(root))
            inventory = build_control.snapshot(root)
            archive = build_control.sealed_archive(root, inventory, Path(temporary))
            self.assertIn(build_control.sha(archive), archive.name)
            with zipfile.ZipFile(archive) as source:
                self.assertEqual(set(source.namelist()), set(inventory))
                for name, item in inventory.items():
                    self.assertEqual(hashlib.sha256(source.read(name)).hexdigest(), item['sha256'])
            # Only read-only attributes on disposable files, no ACL edits.
            for path in root.rglob('*'):
                if path.is_file(): path.chmod(stat.S_IWRITE | stat.S_IREAD)
            archive.chmod(stat.S_IWRITE | stat.S_IREAD)


class PeStructureTests(unittest.TestCase):
    def test_shared_public_corpus_against_preview_and_reference_parsers(self):
        _, images = fixture()
        baseline = images['marshal.exe']
        for case in pe_fixtures.cases():
            with self.subTest(case=case['name']):
                data = pe_fixtures.apply(baseline, case)
                if case['valid']:
                    self.assertEqual(pe_record(data)[1], 'owner-2')
                    self.assertEqual(len(parse_pe(data)['record']), 1024)
                else:
                    with self.assertRaises(ValueError): parse_pe(data)
                    with self.assertRaises(PolicyError): pe_record(data)
        self.assertGreaterEqual(len(pe_fixtures.cases()), 38)

    def test_preview_inspector_applies_entire_corpus_to_unprovisioned_record(self):
        _, images = fixture()
        baseline = bytearray(images['marshal.exe'])
        baseline[512:] = b'MSHPAIR1' + struct.pack('<I',1) + bytes(1012)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'public.exe'
            for case in pe_fixtures.cases():
                with self.subTest(case=case['name']):
                    path.write_bytes(pe_fixtures.apply(baseline, case))
                    if case['valid']:
                        self.assertEqual(prepare_release.pe_info(path)['format'], 'PE32+')
                    else:
                        with self.assertRaises(ValueError): prepare_release.pe_info(path)


def public_bundle(images, sources):
    import preview_provenance as pp
    base = images.absolute()
    inventory = hashlib.sha256(json.dumps(sources, sort_keys=True, indent=2).encode()).hexdigest()
    runs = []
    for label in pp.LABELS:
        env = build_control.preview_environment(base, label)
        root = Path(env['CARGO_TARGET_DIR']) / pp.TARGET / 'release'
        files = {str(root / n): {'bytes': (images/n).stat().st_size, 'sha256': build_control.sha(images/n)}
                 for n in prepare_release.BINARIES}
        record = {'label': label, 'environment': env, 'source_snapshot_sha256': inventory,
                  'generated': dict.fromkeys(['marshal.rc','marshal.res','egl_bindings.rs','wgl_extra_bindings.rs'], 'fixture'),
                  'metadata_command': ['fixture'],
                  'source_seal': {'inventory_sha256': inventory}, 'cwd': str(base/'source'),
                  'cargo_configuration': {}, 'tools': {'cargo': {'path': 'fixture'}},
                  'command': ['fixture', 'build', '-vv', *pp.ARGS[1:]], 'inputs_unchanged': True,
                  'monitor_events': [], 'exit_code': 0, 'outputs': files, 'log_sha256': 'fixture',
                  'dependency_evidence': {'sha256': 'fixture'}}
        runs.append({'record': record, 'record_digest': pp.digest(record),
                     'journal_sha256': 'fixture', 'input_digest': 'fixture'})
    return {'policy': 'marshal-local-pair-v1', 'runs': runs}


class ReproductionTests(unittest.TestCase):
    def test_inventory_is_stable_across_packaging_and_windows_newlines(self):
        data = {'b': {'sha256': 'x', 'bytes': 1}, 'a': {'bytes': 2}}
        raw = build_control.inventory_bytes(data)
        self.assertIn(b'\n', raw)
        self.assertNotIn(b'\r', raw)
        self.assertEqual(raw, build_control.inventory_bytes(json.loads(json.dumps(data, sort_keys=True))))

    def test_metadata_must_use_real_target(self):
        from preview_provenance import measured_inputs
        with self.assertRaisesRegex(ValueError, 'target_directory'):
            measured_inputs({'environment': {'CARGO_TARGET_DIR': 'repeat'}},
                            {'metadata': {'target_directory': 'first'}})

    def test_drift_blocks_pair_even_with_updated_record_digest(self):
        import preview_provenance as pp
        with tempfile.TemporaryDirectory() as tmp:
            images = Path(tmp)
            for n in prepare_release.BINARIES:
                (images/n).write_bytes(b'abc')
            files = {n: {'bytes': 3, 'sha256': build_control.sha(images/n)} for n in prepare_release.BINARIES}
            for field in ('output', 'missing', 'environment', 'dependency', 'flags', 'source', 'exit'):
                bundle = public_bundle(images, {})
                run = bundle['runs'][1]
                record = run['record']
                if field == 'output': next(iter(record['outputs'].values()))['sha256'] = '0'*64
                if field == 'missing': record['outputs'].popitem()
                if field == 'environment': record['environment']['EXTRA'] = '1'
                if field == 'dependency': run['input_digest'] = 'changed'
                if field == 'flags': record['environment']['CARGO_ENCODED_RUSTFLAGS'] = ''
                if field == 'source': record['source_snapshot_sha256'] = 'changed'
                if field == 'exit': record['exit_code'] = 1
                run['record_digest'] = pp.digest(record)
                with self.subTest(field=field), self.assertRaises(ValueError):
                    pp.validate_pair(bundle, {}, files)


class PackageProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        images = cls.root/'images'
        images.mkdir()
        _, files = fixture()
        data = bytearray(files['marshal.exe'])
        data[512:] = b'MSHPAIR1' + struct.pack('<I',1) + bytes(1012)
        for name in prepare_release.BINARIES: (images/name).write_bytes(data)
        cls.baseline = cls.root/'baseline'
        prepare_release.create_package(cls.baseline, images, prepare_release.ROOT, {}, public_bundle(images, {}))

    @classmethod
    def tearDownClass(cls): cls.temporary.cleanup()

    def setUp(self):
        self.directory = self.root/self._testMethodName
        shutil.copytree(self.baseline, self.directory)

    def manifest(self): return json.loads((self.directory/'artifact-manifest.json').read_text())

    def write_manifest(self, value):
        (self.directory/'artifact-manifest.json').write_text(json.dumps(value), encoding='utf-8')

    def test_complete_fixed_profile_and_checksums_pass(self):
        prepare_release.verify(self.directory)

    def test_unsafe_relative_paths_are_rejected_before_join(self):
        for name in ('../escape', '/absolute', 'C:/absolute', r'docs\escape', 'docs//empty',
                     'docs/./dot','third-party/licenses/../outside','third-party/licenses/NUL',
                     'third-party/licenses/COM9.txt','docs/trailing.','docs/a:stream'):
            with self.subTest(name=name), self.assertRaises(ValueError): package_profile.relative_name(name)

    def test_unapproved_manifest_namespace_and_traversal_are_refused(self):
        for name in ('unapproved/data.bin','../escape', '/absolute', 'C:/outside'):
            value = self.manifest()
            value['files'][name] = {'bytes':0,'sha256':'0'*64}
            self.write_manifest(value)
            with self.subTest(name=name), self.assertRaises(ValueError): prepare_release.verify(self.directory)
            self.write_manifest(json.loads((self.baseline/'artifact-manifest.json').read_text()))

    def test_manifest_omission_and_unknown_category_refused(self):
        value = self.manifest()
        del value['files']['docs/BUILD_RELEASE.md']
        self.write_manifest(value)
        with self.assertRaisesRegex(ValueError,'profile file membership'): prepare_release.verify(self.directory)
        value = json.loads((self.baseline/'artifact-manifest.json').read_text())
        value['unapproved_category'] = []
        self.write_manifest(value)
        with self.assertRaisesRegex(ValueError,'manifest schema/category'): prepare_release.verify(self.directory)

    def test_duplicate_json_names_refused(self):
        path = self.directory/'artifact-manifest.json'
        path.write_text('{"files":{},"files":{}}', encoding='utf-8')
        with self.assertRaisesRegex(ValueError,'duplicate JSON'): prepare_release.verify(self.directory)

    def test_missing_and_unexpected_physical_files_refused(self):
        path = self.directory/'extra.bin'
        path.write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError,'directory membership'): prepare_release.verify(self.directory)
        path.unlink()
        (self.directory/'docs/BUILD_RELEASE.md').unlink()
        with self.assertRaisesRegex(ValueError,'directory membership'): prepare_release.verify(self.directory)

    def test_checksum_membership_is_exact_and_unique(self):
        path = self.directory/'SHA256SUMS'
        original = path.read_text()
        lines = original.splitlines(keepends=True)
        for content in (original+lines[0], ''.join(lines[1:]), original+'0'*64+'  unexpected.bin\n'):
            path.write_text(content, encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'checksum'): prepare_release.verify(self.directory)

    def test_invalid_notice_catalog_cannot_select_paths(self):
        path = self.directory/'third-party/dependency-notices.json'
        for name in ('../escape','third-party/licenses/../escape','docs/unapproved.txt','/outside'):
            path.write_text(json.dumps([{'notices':[name]}]), encoding='utf-8')
            with self.subTest(name=name), self.assertRaisesRegex(ValueError,'notice catalog differs'): prepare_release.verify(self.directory)

    def test_duplicate_zip_members_are_rejected(self):
        archive = self.directory/package_profile.profile()['archive']
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(archive, 'a') as output:
                output.writestr('LICENSE-MIT',b'public duplicate')
        with self.assertRaisesRegex(ValueError,'archive exact membership'): prepare_release.verify(self.directory)


if __name__ == '__main__': unittest.main()
