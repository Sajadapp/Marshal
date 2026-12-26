"""Regression coverage for the permanently retired filesystem entry points."""
import contextlib
import io
import json
import unittest
from unittest import mock

import prepare_pairing_payload as preparation
from prepare_release import require_unprovisioned_environment
from prepare_release import pe_info
from pathlib import Path
import struct
import tempfile


class PairingPayloadTests(unittest.TestCase):
    def test_all_legacy_helpers_refuse_before_path_conversion(self):
        class UnusablePath:
            def __fspath__(self):
                raise AssertionError('retired path must never be evaluated')
        path = UnusablePath()
        with mock.patch('builtins.open', side_effect=AssertionError('no input or output opens')):
            for function, arguments in ((preparation.make_payload, (path, 'owner-1')),
                                        (preparation.regular_file, (path,)),
                                        (preparation.sha256, (path,))):
                with self.subTest(function=function.__name__), self.assertRaises(preparation.PreparationDisabledError):
                    function(*arguments)

    def test_cli_refuses_every_form_once_without_echo_or_io(self):
        for args in ([], ['--help'], ['--output', 'do-not-echo'],
                     ['--public-policy', 'do-not-echo'], ['--sign', 'do-not-echo']):
            output = io.StringIO()
            with mock.patch('builtins.open', side_effect=AssertionError('no filesystem access')), contextlib.redirect_stdout(output):
                self.assertEqual(preparation.main(args), 1)
            value = json.loads(output.getvalue())
            self.assertEqual(value['schema_version'], 1)
            self.assertFalse(value['ok'])
            self.assertFalse(value['error']['retryable'])
            self.assertEqual(value['error']['code'], 'E_NATIVE_REVIEW_REQUIRED')
            self.assertNotIn('do-not-echo', output.getvalue())

    def test_preview_packager_rejects_pairing_environment(self):
        require_unprovisioned_environment({'PATH': 'irrelevant'})
        for name in ('MARSHAL_PAIRING_PUBLIC_KEY', 'MARSHAL_PAIRING_RELEASE', 'marshal_pairing_other'):
            with self.assertRaisesRegex(ValueError, 'paired preview packaging is unsupported'):
                require_unprovisioned_environment({name: ''})

    def test_preview_packager_checks_actual_compiled_record(self):
        from test_pairing_remediation import fixture
        _, images = fixture()
        source = bytearray(images['marshal.exe'])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'image.exe'
            path.write_bytes(source)
            with self.assertRaisesRegex(ValueError, 'paired or has an invalid'):
                pe_info(path)
            source[512:] = b'MSHPAIR1' + struct.pack('<I', 1) + bytes(1012)
            path.write_bytes(source)
            self.assertEqual(pe_info(path)['machine'], 'AMD64')
            source[392:400] = b'.absent!'
            path.write_bytes(source)
            with self.assertRaisesRegex(ValueError, 'exactly one unprovisioned'):
                pe_info(path)


if __name__ == "__main__":
    unittest.main()
