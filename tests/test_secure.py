"""Tests for private output paths and optional encryption."""
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from epodoctor.secure import BUNDLE_NAME, pack, prompt, read_bytes, secure_write, unpack

try:
    import cryptography  # noqa: F401
except ImportError:
    HAS_CRYPTO = False
else:
    HAS_CRYPTO = True


class SecureStorageTests(unittest.TestCase):
    def test_exclusive_private_outputs(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "new"
            secure_write(out, {"report.html": "example"})
            self.assertEqual((out / "report.html").read_text(), "example")
            with self.assertRaises((ValueError, OSError)):
                secure_write(out, {"report.html": "other"})
            self.assertEqual((out / "report.html").read_text(), "example")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((out / "report.html").stat().st_mode), 0o600)

    def test_reject_mixed_and_invalid_names(self):
        with tempfile.TemporaryDirectory() as temp:
            for files in ({"../escape": "bad"}, {BUNDLE_NAME: b"x", "report.html": "x"}):
                with self.assertRaises(ValueError):
                    secure_write(Path(temp) / "new", files)
            self.assertFalse((Path(temp) / "new").exists())

    @unittest.skipIf(os.name == "nt", "Unprivileged Windows symlink setup is variable")
    def test_link_and_shared_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "dest"
            dest.mkdir(mode=0o755)
            with self.assertRaises(ValueError):
                secure_write(dest, {"report.html": "x"})
            linked = Path(temp) / "link"
            linked.symlink_to(dest)
            with self.assertRaises(ValueError):
                secure_write(linked / "child", {"report.html": "x"})
            self.assertEqual(list(dest.iterdir()), [])

    def test_bounded_reads(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test"
            path.write_bytes(b"example")
            self.assertEqual(read_bytes(path, 7), b"example")
            with self.assertRaises(ValueError):
                read_bytes(path, 6)

    @unittest.skipUnless(os.name == "nt", "Windows ACL test")
    def test_windows_protected_dacl(self):
        import ctypes
        from ctypes import wintypes as w

        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "new"
            secure_write(out, {"report.html": "example"})
            api = ctypes.WinDLL("advapi32", use_last_error=True)
            for path in (out, out / "report.html"):
                get = api.GetFileSecurityW
                get.argtypes = [w.LPCWSTR, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
                get.restype = w.BOOL
                needed = w.DWORD()
                get(str(path), 4, None, 0, ctypes.byref(needed))  # DACL_SECURITY_INFORMATION
                self.assertGreater(needed.value, 0)
                descriptor = ctypes.create_string_buffer(needed.value)
                self.assertTrue(get(str(path), 4, descriptor, needed, ctypes.byref(needed)))
                control = w.WORD()
                revision = w.DWORD()
                self.assertTrue(api.GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision)))
                self.assertTrue(control.value & 0x1000)  # SE_DACL_PROTECTED

    def test_confirmation_mismatch(self):
        with patch("getpass.getpass", side_effect=["example-passphrase", "different-passphrase"]):
            with self.assertRaises(ValueError):
                prompt(confirm=True)


@unittest.skipUnless(HAS_CRYPTO, "Optional cryptography package is not installed")
class EncryptionTests(unittest.TestCase):
    def test_roundtrip_unique_tamper(self):
        files = {"report.html": "Long fictional test content", "findings.json": '{"test": true}'}
        first = pack(files, "a long test passphrase")
        second = pack(files, "a long test passphrase")
        self.assertNotEqual(first, second)
        self.assertNotIn(b"Long fictional test content", first)
        self.assertEqual(unpack(first, "a long test passphrase"), files)
        for changed, password in (
            (first, "wrong test passphrase"),
            (first[:-1] + bytes([first[-1] ^ 1]), "a long test passphrase"),
            (first[:-20], "a long test passphrase"),
        ):
            with self.assertRaises(ValueError):
                unpack(changed, password)

    def test_cli_encrypted_roundtrip(self):
        from epodoctor.__main__ import main
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)
            password="a long test passphrase"
            with patch("epodoctor.secure.prompt", return_value=password):
                main(["demo","--encrypt","--out",str(base/"encrypted")])
                self.assertEqual([p.name for p in (base/"encrypted").iterdir()], [BUNDLE_NAME])
                main(["decrypt","--input",str(base/"encrypted"/BUNDLE_NAME),"--out",str(base/"plain")])
            self.assertIn("SQL-TCP",(base/"plain"/"findings.json").read_text(encoding="utf-8"))
            with self.assertRaises((ValueError,OSError)):
                secure_write(base/"plain",{BUNDLE_NAME:b"secret"})
