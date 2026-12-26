"""Selected remediation tests with public byte fixtures only. Preserve evidence.

No test reads registry/certificates, generates/imports keys, signs, builds or
creates filesystem fixtures. Filesystem attacks exercise the disabled boundary.
"""
import contextlib
import hashlib
import io
import json
import struct
import unittest
from pathlib import Path
from unittest import mock

import prepare_pairing_payload as retired
from pairing_public_policy import PolicyError, load_policy
from pairing_review_contract import canonical, parse_approval, pe_record, check_images, acl_contract

REVIEWER = 'S-1-5-21-1-2-3-1001'
AGENT = 'S-1-5-21-1-2-3-1002'
BUILDER = 'S-1-5-21-1-2-3-1003'


def fixture():
    # Synthetic parser-shaped public data, never generated/imported as a key.
    blob = struct.pack('<6I', 0x31415352, 3072, 3, 384, 0, 0) + b'\x01\x00\x01' + b'\x81' * 384
    key = blob.hex()
    record = bytearray(1024)
    record[:8] = b'MSHPAIR1'
    struct.pack_into('<III', record, 8, 1, len(key), len('owner-2'))
    record[20:20 + len(key)] = key.encode()
    record[852:859] = b'owner-2'
    pe = bytearray(1536)
    pe[:2] = b'MZ'
    struct.pack_into('<I', pe, 60, 128)
    pe[128:132] = b'PE\0\0'
    struct.pack_into('<HH', pe, 132, 0x8664, 1)
    struct.pack_into('<H', pe, 148, 240)
    struct.pack_into('<H', pe, 152, 0x20b)
    struct.pack_into('<I', pe, 212, 512)
    struct.pack_into('<II', pe, 184, 4096, 512)
    struct.pack_into('<I', pe, 208, 8192)
    pe[392:400] = b'.mshpair'
    struct.pack_into('<IIII', pe, 400, 1024, 4096, 1024, 512)
    struct.pack_into('<I', pe, 428, 0x40000040)
    pe[512:] = record
    images = {}
    for name in ('marshal.exe', 'marshal-desktop.exe', 'marshal-system.exe'):
        image = pe.copy()
        image[66:66 + len(name)] = name.encode('ascii')
        images[name] = bytes(image)
    approval = {'schema_version': 2, 'protocol': 2, 'epoch': 2, 'release': 'owner-2',
                'version': '0.1.0', 'not_before': 100, 'expires': 200,
                'owner_sid': 'S-1-5-21-1-2-3-1004', 'custodian_sid': 'S-1-5-21-1-2-3-1005',
                'reviewer_sha256': 'b'*64, 'source_sha256': 'c'*64, 'build_evidence_sha256': 'd'*64,
                'public_key_hex': key, 'public_key_sha256': hashlib.sha256(blob).hexdigest(),
                'reviewer_sid': REVIEWER, 'agent_sid': AGENT, 'build_sid': BUILDER,
                'images': {name: hashlib.sha256(data).hexdigest() for name, data in images.items()}}
    return approval, images


class RemediationTests(unittest.TestCase):
    def test_acl_model_refuses_untrusted_owner_null_dacl_and_write_grants(self):
        self.assertTrue(acl_contract('S-1-5-18', [(0, 0, 0x20019, REVIEWER)], 0xd0026))
        variants = [(REVIEWER, [], 0xd0026), ('S-1-5-18', None, 0xd0026),
                    ('S-1-5-18', [(0, 0, 2, AGENT)], 0xd0026),
                    ('S-1-5-18', [(0, 0, 0x40000, BUILDER)], 0xd0026),
                    ('S-1-5-18', [(5, 0, 0, REVIEWER)], 0xd0026)]
        for owner, aces, forbidden in variants:
            with self.subTest(owner=owner, aces=aces), self.assertRaises(PolicyError):
                acl_contract(owner, aces, forbidden)

    def test_exact_public_contract_and_three_records(self):
        approval, images = fixture()
        accepted = parse_approval(canonical(approval), 2, REVIEWER, 120)
        self.assertTrue(check_images(accepted, images))

    def test_ordinary_agent_and_builder_identity_refused(self):
        approval, _ = fixture()
        for caller in (AGENT, BUILDER, '', 'S-1-5-18'):
            with self.subTest(caller=caller), self.assertRaises(PolicyError):
                parse_approval(canonical(approval), 2, caller, 120)

    def test_equal_identities_refused(self):
        approval, _ = fixture()
        approval['agent_sid'] = REVIEWER
        with self.assertRaises(PolicyError):
            parse_approval(canonical(approval), 2, REVIEWER, 120)

    def test_missing_malformed_duplicate_and_future_schema_refused(self):
        approval, _ = fixture()
        for raw in (b'', b'{}', b'{"epoch":2,"epoch":2}', canonical(approval) + b'\n'):
            with self.subTest(size=len(raw)), self.assertRaises(PolicyError):
                parse_approval(raw, 2, REVIEWER, 120)
        approval['schema_version'] = 3
        with self.assertRaises(PolicyError):
            parse_approval(canonical(approval), 2, REVIEWER, 120)

    def test_epoch_downgrade_and_partial_update_fail(self):
        approval, _ = fixture()
        for floor in (0, 1, 3, True):
            with self.subTest(floor=floor), self.assertRaises(PolicyError):
                parse_approval(canonical(approval), floor, REVIEWER, 120)

    def test_invalid_release_identities_refused(self):
        approval, _ = fixture()
        for release in ('', '../release', 'owner 2', 'owner\n', 'فارسی', 'a' * 129):
            with self.subTest(release=release), self.assertRaises(PolicyError):
                parse_approval(canonical({**approval, 'release': release}), 2, REVIEWER, 120)

    def test_substituted_public_fingerprint_refused(self):
        approval, _ = fixture()
        approval['public_key_sha256'] = '0' * 64
        with self.assertRaises(PolicyError):
            parse_approval(canonical(approval), 2, REVIEWER, 120)

    def test_changed_key_and_pin_in_candidate_cannot_change_approved_record(self):
        approval, images = fixture()
        changed = bytearray(images['marshal.exe'])
        changed[512 + 20 + 100] = ord('2')
        with self.assertRaises(PolicyError):
            check_images(approval, {**images, 'marshal.exe': bytes(changed)})

    def test_changed_embedded_release_refused_even_with_candidate_digest(self):
        approval, images = fixture()
        changed = bytearray(images['marshal.exe'])
        changed[512 + 852:512 + 859] = b'owner-1'
        # Whole-file digest alone does not authorize changing the approved release.
        changed_approval = {**approval, 'images': {**approval['images'],
            'marshal.exe': hashlib.sha256(changed).hexdigest()}}
        with self.assertRaises(PolicyError):
            check_images(changed_approval, {**images, 'marshal.exe': bytes(changed)})

    def test_decoy_record_cannot_hide_changed_executable(self):
        approval, images = fixture()
        changed = bytearray(images['marshal.exe'])
        changed[100] ^= 1
        with self.assertRaises(PolicyError):
            check_images(approval, {**images, 'marshal.exe': bytes(changed)})

    def test_missing_writable_executable_duplicate_or_overlapping_section_refused(self):
        _, images = fixture()
        base = images['marshal.exe']
        variants = [b'MZ', base[:512]]
        writable = bytearray(base)
        struct.pack_into('<I', writable, 428, 0xc0000040)
        variants.append(bytes(writable))
        executable = bytearray(base)
        struct.pack_into('<I', executable, 428, 0x60000040)
        variants.append(bytes(executable))
        duplicate = bytearray(base)
        struct.pack_into('<H', duplicate, 134, 2)
        duplicate[432:472] = duplicate[392:432]
        variants.append(bytes(duplicate))
        for image in variants:
            with self.subTest(size=len(image)), self.assertRaises(PolicyError):
                pe_record(image)

    def test_all_three_images_required(self):
        approval, images = fixture()
        del images['marshal-system.exe']
        with self.assertRaises(PolicyError):
            check_images(approval, images)

    def test_python_reparse_race_output_and_pin_requests_never_reach_io(self):
        # A malicious path object would execute validation/use side effects if
        # accessed. The retired entry points reject before touching it.
        class HostilePath:
            def __fspath__(self):
                raise AssertionError('path resolution must never occur')
        with mock.patch.object(Path, 'open', side_effect=AssertionError('no file opens')):
            for function, arguments in ((retired.make_payload, (HostilePath(), 'owner-2')),
                                         (retired.sha256, (HostilePath(),)),
                                         (retired.regular_file, (HostilePath(),)),
                                         (load_policy, (HostilePath(), '0' * 64, 'owner-2'))):
                with self.assertRaises((retired.PreparationDisabledError, PolicyError)):
                    function(*arguments)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(retired.main(['--output', 'do-not-open', '--expected-release', 'arbitrary']), 1)
            self.assertNotIn('do-not-open', output.getvalue())
            self.assertEqual(json.loads(output.getvalue())['error']['code'], 'E_NATIVE_REVIEW_REQUIRED')


if __name__ == '__main__':
    unittest.main()
