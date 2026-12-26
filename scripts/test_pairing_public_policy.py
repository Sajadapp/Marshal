"""Public parser fixtures only. No key generation, signature, import or certificate access."""
import contextlib
import hashlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_pairing_hygiene as hygiene
import prepare_pairing_payload as preparation
from pairing_public_policy import PolicyError, load_policy, unique_object, validate_policy


def public_fixture():
    # Parser-shaped, mathematically unvalidated bytes. Never a generated RSA key.
    blob = struct.pack('<6I', 0x31415352, 3072, 3, 384, 0, 0) + b'\x01\x00\x01' + b'\x81' * 384
    return {'schema_version': 1, 'release': 'owner-1', 'public_key_hex': blob.hex()}, hashlib.sha256(blob).hexdigest()


class PublicPolicyTests(unittest.TestCase):
    def test_policy_declines_key_containers_without_open(self):
        with mock.patch.object(Path, 'open', side_effect=AssertionError('must not open')):
            with self.assertRaises(PolicyError):
                load_policy(Path('not-a-policy.pfx'), '0' * 64, 'owner-1')

    def test_legacy_payload_arguments_refuse_without_output(self):
        capture = io.StringIO()
        with mock.patch('builtins.open', side_effect=AssertionError('retired tool must not open files')):
            with contextlib.redirect_stdout(capture):
                result = preparation.main(['--public-policy', 'absent', '--output', 'absent'])
        self.assertEqual(result, 1)
        value = json.loads(capture.getvalue())
        self.assertEqual(value['schema_version'], 1)
        self.assertFalse(value['ok'])
        self.assertEqual(value['error']['code'], 'E_NATIVE_REVIEW_REQUIRED')

    def test_scope_escape_creates_no_output(self):
        value, pin = public_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = root / 'public.json'
            policy.write_text(json.dumps(value))
            output = root / 'outside.json'
            with contextlib.redirect_stdout(io.StringIO()):
                result = preparation.main(['--public-policy', str(policy), '--expected-public-key-sha256', pin,
                                           '--expected-release', 'owner-1', '--build-dir', str(root), '--output', str(output)])
            self.assertEqual(result, 1)
            self.assertFalse(output.exists())

    def test_empty_image_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / 'marshal.exe'
            image.write_bytes(b'')
            with self.assertRaises(ValueError):
                preparation.regular_file(image)

    def test_historical_v1_serialization_only(self):
        digest = 'a' * 64
        payload = {'release': 'owner-1', 'protocol': 1, 'helper_sha256': digest,
                   'cli_sha256': digest, 'desktop_sha256': digest}
        expected = ('{"cli_sha256":"' + digest + '","desktop_sha256":"' + digest
                    + '","helper_sha256":"' + digest + '","protocol":1,"release":"owner-1"}')
        self.assertEqual(json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True), expected)

    def test_pin_and_release_match(self):
        value, pin = public_fixture()
        self.assertEqual(validate_policy(value, pin, 'owner-1'), value)

    def test_substitution_and_missing_approval_rejected(self):
        value, pin = public_fixture()
        for expected, release in (('0' * 64, 'owner-1'), ('', 'owner-1'), (pin, 'other')):
            with self.subTest(expected=expected, release=release), self.assertRaises(PolicyError):
                validate_policy(value, expected, release)

    def test_identity_spelling_matches_native_contract(self):
        from pairing_review_contract import canonical, parse_approval
        from test_pairing_remediation import fixture, REVIEWER
        value, _ = fixture()
        for sid in ('S-1-5-21-01-2-3-1002', 'S-1-5-21-1-2-3-4294967296'):
            with self.assertRaises(PolicyError):
                parse_approval(canonical({**value, 'agent_sid': sid}), 2, REVIEWER, 120)

    def test_extra_missing_and_bool_schema_rejected(self):
        value, pin = public_fixture()
        variants = [{**value, 'private_key': 'forbidden'}, {**value, 'approved': True},
                    {**value, 'schema_version': True}, {'release': 'owner-1'}]
        for item in variants:
            with self.subTest(fields=list(item)), self.assertRaises(PolicyError):
                validate_policy(item, pin, 'owner-1')

    def test_duplicate_json_fields_rejected(self):
        with self.assertRaises(PolicyError):
            json.loads('{"release":"one","release":"two"}', object_pairs_hook=unique_object)

    def test_private_blob_magic_invalid_bits_and_encoding_rejected(self):
        value, pin = public_fixture()
        for text in ('52534132' + value['public_key_hex'][8:], value['public_key_hex'].upper(),
                     '00', value['public_key_hex'] + '00'):
            with self.subTest(size=len(text)), self.assertRaises(PolicyError):
                validate_policy({**value, 'public_key_hex': text}, pin, 'owner-1')

    def test_no_signing_arguments_and_no_secret_echo(self):
        for flag in ('--sign', '--private-key', '--pin', '--provider', '--release'):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(preparation.main([flag, 'do-not-echo']), 1)
            self.assertNotIn('do-not-echo', output.getvalue())
            self.assertEqual(json.loads(output.getvalue())['error']['code'], 'E_NATIVE_REVIEW_REQUIRED')

    def test_wrong_pin_stops_before_image_read(self):
        value, _ = public_fixture()
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / 'public.json'
            policy.write_text(json.dumps(value))
            with mock.patch.object(preparation, 'make_payload') as images, contextlib.redirect_stdout(io.StringIO()):
                result = preparation.main(['--public-policy', str(policy), '--expected-public-key-sha256', '0' * 64,
                                          '--expected-release', 'owner-1', '--build-dir', directory,
                                          '--output', str(Path(directory) / 'absent.json')])
            self.assertEqual(result, 1)
            images.assert_not_called()
            self.assertFalse((Path(directory) / 'absent.json').exists())

    def test_private_key_marker_reports_no_content(self):
        text = '-----BEGIN ' + 'PRIVATE KEY-----\nnever-report-this'
        findings = hygiene.text_findings(text)
        self.assertEqual(findings, [{'rule': 'PRIVATE_KEY_MARKER', 'line': 1}])
        self.assertNotIn('never-report-this', repr(findings))

    def test_key_containers_never_opened(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(Path, 'open', side_effect=AssertionError('must not open')):
                self.assertEqual(hygiene.inspect_file(root / 'owner.pfx', root),
                                 [{'rule': 'KEY_CONTAINER_NOT_OPENED'}])

    def test_scanner_requires_explicit_paths(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(hygiene.main([]), 1)


if __name__ == '__main__':
    unittest.main()
