"""Public-byte comparisons only. Synthetic receipts cannot authorize a release."""
import contextlib
import io
import json
from pathlib import Path, PureWindowsPath
import tempfile
import unittest
from unittest.mock import patch

import pairing_evidence as evidence
from pairing_evidence import canonical, digest
from pairing_public_policy import PolicyError
from pairing_review_contract import parse_approval
from test_pairing_remediation import fixture, REVIEWER


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'case'
        self.root.mkdir()
        self.approval, self.images = fixture()
        for name, raw in self.images.items():
            (self.root / name).write_bytes(raw)
        entry = {'bytes': 1, 'sha256': '7' * 64}
        source = canonical(dict.fromkeys(['Cargo.toml', 'Cargo.lock', '.cargo/config.toml'], entry))
        (self.root / 'source-inputs.json').write_bytes(source)
        target = PureWindowsPath('C:/unopened/build')
        self.build = {'exit_code': 0, 'inputs_unchanged': True, 'monitor_events': [],
                      'environment': {'CARGO_TARGET_DIR': str(target), 'CARGO_BUILD_TARGET': evidence.TRIPLE,
                                      'CARGO_NET_OFFLINE': 'true', 'MARSHAL_CONTROLLED_BUILD': '1',
                                      'MARSHAL_PAIRING_PUBLIC_KEY': self.approval['public_key_hex'],
                                      'MARSHAL_PAIRING_RELEASE': 'owner-2'},
                      'tools': {'cargo': {'path': 'unopened'}},
                      'command': ['unopened', 'build', '-vv', '--workspace', '--bins', '--release', '--locked', '--offline'],
                      'dependency_evidence': {'sha256': '9'*64}, 'log_sha256': '8'*64,
                      'source_snapshot_sha256': digest(source), 'source_seal': {'inventory_sha256': digest(source)},
                      'cargo_configuration': entry,
                      'outputs': {str(target / evidence.TRIPLE / 'release' / n): {'bytes': len(b), 'sha256': digest(b)}
                                  for n, b in self.images.items()}}
        (self.root / 'build-evidence.json').write_bytes(canonical(self.build))
        self.approval.update(source_sha256=digest(source), build_evidence_sha256=digest(canonical(self.build)))

    def stage_review(self, returned=False):
        a = self.approval
        copy = canonical(a)
        (self.root / 'approval-copy.json').write_bytes(copy)
        p = {k: a[k] for k in ('version', 'release', 'epoch', 'protocol', 'expires', 'not_before', 'public_key_sha256')}
        p.update(purpose='marshal-pairing', approval_sha256=digest(copy), cli_sha256=digest(self.images['marshal.exe']),
                 desktop_sha256=digest(self.images['marshal-desktop.exe']), helper_sha256=digest(self.images['marshal-system.exe']))
        r = {k: a[k] for k in ('reviewer_sid', 'reviewer_sha256', 'build_evidence_sha256', 'source_sha256')}
        r.update(schema_version=2, ok=True, signed=False, manifest_verified=False, manifest_sha256=None,
                 approval_epoch=2, approval_sha256=digest(copy), embedded_records_match=True,
                 owner_approved_image_hashes_match=True, payload=p, payload_sha256=digest(canonical(p)),
                 scope='public consistency only, independent owner decision required')
        envelope = dict(schema_version=1, ok=True, data=r)
        (self.root / 'pre-review.json').write_bytes(canonical(envelope))
        if returned:
            # Deliberate placeholder. Only the native CNG tests verify signatures.
            raw = canonical(dict(payload=p, signature='a'*768))
            (self.root / 'marshal-pairing.json').write_bytes(raw)
            r.update(manifest_verified=True, manifest_sha256=digest(raw))
            (self.root / 'post-review.json').write_bytes(canonical(envelope))

    def run_case(self, stage, success=False, at=120):
        output = io.StringIO()
        with patch.object(evidence, 'TARGET', self.root.parent), patch.object(evidence.time, 'time', return_value=at), contextlib.redirect_stdout(output):
            rc = evidence.main([stage, 'case'])
        result = json.loads(output.getvalue())
        self.assertEqual(rc, 0 if success else 2, result)
        self.assertIs(result['consistent'], success)
        self.assertIs(result['authorized'], False)
        self.assertNotIn('payload', result)
        if success:
            self.assertIs(result['signature_checked_by_this_tool'], False)
        return result

    def test_inventory_before_after_are_only_correspondence_records(self):
        self.run_case('inventory', True)
        self.run_case('before')
        self.stage_review()
        before = self.run_case('before', True, 100)
        self.run_case('after')
        self.stage_review(True)
        after = self.run_case('after', True, 199)
        self.assertEqual(before['pre_review_sha256'], after['pre_review_sha256'])
        self.assertEqual(after['manifest_sha256'], digest((self.root / 'marshal-pairing.json').read_bytes()))
        self.run_case('after', at=200)
        self.run_case('before')

    def test_every_required_file_and_exact_membership(self):
        self.stage_review(True)
        for path in list(self.root.iterdir()):
            raw = path.read_bytes()
            path.unlink()
            self.run_case('after')
            path.write_bytes(raw)
        (self.root / 'extra.exe').write_bytes(b'other')
        self.run_case('after')

    def test_replaced_role_and_changed_build_anchor(self):
        for name, raw in self.images.items():
            (self.root / name).write_bytes(raw + b'x')
            self.run_case('inventory')
            (self.root / name).write_bytes(raw)
        self.build['environment']['MARSHAL_PAIRING_RELEASE'] = 'different'
        (self.root / 'build-evidence.json').write_bytes(canonical(self.build))
        self.run_case('inventory')

    def test_drift_duplicate_fields_and_malformed_receipts(self):
        self.stage_review(True)
        for name in evidence.STAGES['after'] - set(self.images):
            path = self.root / name
            raw = path.read_bytes()
            for bad in (b'{"ok":true,"ok":false}', b'null', b'['*3000, b'{}', b'x'*17000):
                path.write_bytes(bad)
                self.run_case('after')
            path.write_bytes(raw)
        for name, field, value in [('pre-review.json', 'signed', 0), ('post-review.json', 'manifest_verified', False),
                                   ('post-review.json', 'reviewer_sha256', '0'*64), ('pre-review.json', 'approval_epoch', True),
                                   ('pre-review.json', 'payload_sha256', '1'*64)]:
            path = self.root / name
            raw = path.read_bytes()
            item = json.loads(raw)
            item['data'][field] = value
            path.write_bytes(canonical(item))
            self.run_case('after')
            path.write_bytes(raw)
        manifest = self.root / 'marshal-pairing.json'
        raw = manifest.read_bytes()
        for changed in (raw + b' ', raw.replace(b'a'*768, b'b'*768), raw.replace(b'owner-2', b'owner-3')):
            manifest.write_bytes(changed)
            self.run_case('after')

    def test_five_roles_and_v2_bindings_are_mandatory(self):
        for field, value in [('owner_sid', REVIEWER), ('custodian_sid', self.approval['agent_sid']),
                             ('protocol', 1), ('version', '0.1.1'), ('schema_version', 1), ('not_before', 0),
                             ('expires', 100 + 90*86400 + 1), ('reviewer_sha256', 'G'*64),
                             ('images', dict.fromkeys(self.images, 'a'*64)), ('source_sha256', None)]:
            with self.subTest(field=field), self.assertRaises(PolicyError):
                parse_approval(canonical({**self.approval, field: value}), 2, REVIEWER, 120)
        self.approval['build_evidence_sha256'] = '2'*64
        self.stage_review(True)
        self.run_case('after')

    def test_no_trust_switch_or_path_escape(self):
        for args in (['inventory', '../escape'], ['inventory', 'NUL'], ['after', 'case', '--policy', 'hidden'], ['--sign']):
            output = io.StringIO()
            with patch.object(Path, 'iterdir', side_effect=AssertionError('no staging access')), contextlib.redirect_stdout(output):
                self.assertEqual(evidence.main(args), 2)
            self.assertNotIn('hidden', output.getvalue())
            self.assertFalse(json.loads(output.getvalue())['authorized'])
