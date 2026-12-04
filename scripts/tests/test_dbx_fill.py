"""Tests for dbx-fill: ESL build/parse, dummy hashes, size math, verify."""

import contextlib
import hashlib
import io
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from uefi_vars import efivarfs, esl, signing
from dbx_fill import cli
from dbx_fill.cli import DBX, OWNER, dummy_count, dummy_hash, make_esl


class EslTest(unittest.TestCase):
    def test_make_esl_roundtrip(self):
        for n in (0, 1, 2, 3, 20, 511):
            sigs = esl.parse(make_esl(n))
            self.assertEqual(len(sigs), n, n)
            for i, (t, owner, digest) in enumerate(sigs):
                self.assertEqual(t, esl.SHA256_T, n)
                self.assertEqual(owner, OWNER, n)
                self.assertEqual(digest, dummy_hash(i), n)

    def test_make_esl_header(self):
        n = 4
        data = make_esl(n)
        self.assertEqual(len(data), esl.HDR + esl.SIG * n)
        ls, hs, ss = struct.unpack_from('<III', data, 16)
        self.assertEqual(ls, esl.HDR + esl.SIG * n)
        self.assertEqual(hs, 0)
        self.assertEqual(ss, esl.SIG)
        self.assertEqual(data[:16], esl.SHA256_T)

    def test_parse_empty(self):
        self.assertEqual(esl.parse(b''), [])
        self.assertEqual(esl.parse(make_esl(0)), [])

    def test_parse_concat(self):
        a = make_esl(3)
        b = esl.build_sha256_esl((OWNER, dummy_hash(i)) for i in range(3, 5))
        self.assertEqual(len(esl.parse(a + b)), 5)

    def test_parse_malformed(self):
        with self.assertRaises(ValueError):
            esl.parse(b'\x00' * 28)                  # ListSize 0 < 28
        hdr = bytearray(b'\x00' * 28)                # header claiming 100 B
        struct.pack_into('<I', hdr, 16, 100)
        with self.assertRaises(ValueError):
            esl.parse(bytes(hdr))                    # ListSize beyond payload


class DummyHashTest(unittest.TestCase):
    def test_deterministic_and_distinct(self):
        self.assertEqual(dummy_hash(0), dummy_hash(0))
        self.assertEqual(len(dummy_hash(3)), 32)
        self.assertNotEqual(dummy_hash(1), dummy_hash(2))
        self.assertEqual(dummy_hash(42), hashlib.sha256(b'dummy-dbx-42').digest())


class SizeMathTest(unittest.TestCase):
    def test_counts(self):
        # (kb*1024 - header) headroom, 48 B per entry
        self.assertEqual(dummy_count(1), 20)
        self.assertEqual(dummy_count(24), 511)
        self.assertEqual(len(make_esl(dummy_count(24))), 28 + 48 * 511)

    def test_small_kb_exits_before_any_io(self):
        cli.STATE = Path('/nonexistent')
        with self.assertRaises(SystemExit):
            cli.apply(0)                     # -1 entries -> 'KB too small'

    def test_dbx_path(self):
        self.assertEqual(DBX.name, 'dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f')


class UserKeypairTest(unittest.TestCase):
    def test_unset_returns_none(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('KEY', None)
            os.environ.pop('CRT', None)
            self.assertIsNone(signing.user_keypair())

    def test_set_returns_paths(self):
        with tempfile.TemporaryDirectory() as d:
            k = os.path.join(d, 'k.key')
            c = os.path.join(d, 'c.crt')
            open(k, 'w').close()
            open(c, 'w').close()
            with mock.patch.dict(os.environ, {'KEY': k, 'CRT': c}):
                self.assertEqual(signing.user_keypair(), (k, c))

    def test_missing_file_fails(self):
        with mock.patch.dict(os.environ, {'KEY': '/nonexistent/k', 'CRT': '/nonexistent/c'}):
            with self.assertRaises(SystemExit):
                signing.user_keypair()


class WriteDbxTest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        cli.STATE = Path(self._td.name)

    def tearDown(self):
        cli.STATE = Path(os.environ.get('STATE', '/var/lib/dbx-fill'))
        self._td.cleanup()

    def test_user_mode_signs(self):
        payload = make_esl(1)
        with mock.patch.object(signing, 'user_keypair', return_value=('k', 'c')) as uk, \
             mock.patch.object(signing, 'sign_esl', return_value=b'AUTH') as sg, \
             mock.patch.object(efivarfs, 'write_var') as w:
            cli.write_dbx(payload, append=True)
        uk.assert_called_once_with()
        sg.assert_called_once_with(payload, 'k', 'c', cli.STATE, append=True)
        w.assert_called_once_with(DBX, b'AUTH', append=True)

    def test_setup_mode_writes_unsigned(self):
        payload = make_esl(2)
        with mock.patch.object(signing, 'user_keypair', return_value=None), \
             mock.patch.object(signing, 'sign_esl') as sg, \
             mock.patch.object(efivarfs, 'setup_mode', return_value=True), \
             mock.patch.object(efivarfs, 'write_var') as w:
            cli.write_dbx(payload, append=False)
        sg.assert_not_called()
        w.assert_called_once_with(DBX, payload, append=False)

    def test_user_mode_without_keys_fails(self):
        with mock.patch.object(signing, 'user_keypair', return_value=None), \
             mock.patch.object(efivarfs, 'setup_mode', return_value=False), \
             mock.patch.object(efivarfs, 'write_var') as w:
            with self.assertRaises(SystemExit):
                cli.write_dbx(make_esl(1), append=True)
        w.assert_not_called()


class VerifyTest(unittest.TestCase):
    """verify() decisions and their printed SUCCESS/FAILURE line."""

    N = 3
    ORIG_ESL = esl.build_sha256_esl([(b'\x11' * 16, b'\xaa' * 32),
                                     (b'\x22' * 16, b'\xbb' * 32)])

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        cli.STATE = Path(self._td.name)
        (cli.STATE / 'n').write_text(str(self.N))
        (cli.STATE / 'dbx.orig.esl').write_bytes(self.ORIG_ESL)

    def tearDown(self):
        cli.STATE = Path(os.environ.get('STATE', '/var/lib/dbx-fill'))
        self._td.cleanup()

    def _verify(self, dbx_bytes):
        out = io.StringIO()
        with mock.patch.object(cli, 'read_dbx', return_value=dbx_bytes), \
             contextlib.redirect_stdout(out):
            ok = cli.verify()
        return ok, out.getvalue()

    def test_success_when_all_dummies_and_originals_present(self):
        ok, out = self._verify(self.ORIG_ESL + make_esl(self.N))
        self.assertTrue(ok)
        self.assertIn('SUCCESS', out)

    def test_failure_when_some_dummies_missing(self):
        ok, out = self._verify(self.ORIG_ESL + make_esl(self.N - 1))
        self.assertFalse(ok)
        self.assertIn('FAILURE', out)

    def test_failure_when_originals_dropped(self):
        ok, out = self._verify(make_esl(self.N))
        self.assertFalse(ok)
        self.assertIn('FAILURE', out)

    def test_tolerates_double_apply_duplicate_dummies(self):
        # The same dummy ESL appended twice must still verify: the set-based
        # checks collapse the duplicated records.
        ok, out = self._verify(self.ORIG_ESL + make_esl(self.N) * 2)
        self.assertTrue(ok)
        self.assertIn('SUCCESS', out)

    def test_tolerates_foreign_entries(self):
        # An unrelated entry besides originals+dummies is tolerated: only
        # coverage of the expected records is asserted.
        extra = esl.build_sha256_esl([(b'\x33' * 16, b'\xcc' * 32)])
        ok, _ = self._verify(self.ORIG_ESL + make_esl(self.N) + extra)
        self.assertTrue(ok)


if __name__ == '__main__':
    unittest.main()
