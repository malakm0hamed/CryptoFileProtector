import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from key_manager import generate_rsa_keys, generate_symmetric_keys, rsa_keys_exist
from main_controller import ProtectionError, protect_file, recover_and_verify_file
from packager import unpack_from_sec_file

PROJECT_DIR = Path(__file__).resolve().parent
SAMPLE_FILES = ("sample.txt", "sample.docx", "sample.pptx")


def _edit_package(sec_path, field, mutate, out_path):
    with open(sec_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if field in ("original_name",):
        data[field] = mutate(data[field])
    else:
        raw = bytearray(base64.b64decode(data[field]))
        mutate(raw)
        data[field] = base64.b64encode(bytes(raw)).decode()
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f)
    return out_path


class FileProtectionSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="crypto_file_tests_")
        cls.keys_dir = os.path.join(cls.tmp.name, "Keys")
        cls.pub, cls.priv = generate_rsa_keys(cls.keys_dir)
        cls.out = os.path.join(cls.tmp.name, "out")
        os.makedirs(cls.out)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _protect(self, sample):
        src = PROJECT_DIR / "test_files" / sample
        sec = os.path.join(self.out, sample + ".sec")
        result = protect_file(str(src), sec, self.pub, generate_symmetric_keys())
        return src, sec, result

    # --- required features ---------------------------------------------------
    def test_roundtrip_all_formats(self):
        for sample in SAMPLE_FILES:
            with self.subTest(file=sample):
                src, sec, result = self._protect(sample)
                original = src.read_bytes()
                self.assertNotEqual(result["ciphertext"], original)
                rec = recover_and_verify_file(sec, self.priv, output_dir=self.out)
                self.assertEqual(rec["status"], "Match")
                self.assertTrue(rec["is_match"])
                self.assertEqual(Path(rec["recovered_path"]).read_bytes(), original)

    def test_integrity_chain_sizes(self):
        _, _, result = self._protect("sample.txt")
        self.assertEqual(len(result["stages"]["sha256"]) // 2, 32)
        self.assertEqual(len(result["stages"]["des_cipher"]) // 2, 40)
        self.assertEqual(len(result["stages"]["aes_cipher"]) // 2, 48)
        self.assertEqual(len(result["stages"]["rsa_cipher"]) // 2, 256)

    # --- DES key now travels inside the package -------------------------------
    def test_recovery_needs_no_session_keys(self):
        # Simulates closing the app: nothing but the .sec file and the private key remain.
        _, sec, _ = self._protect("sample.docx")
        pkg = unpack_from_sec_file(sec)
        self.assertIn("enc_des_key", pkg)
        rec = recover_and_verify_file(sec, self.priv, output_dir=self.out)
        self.assertEqual(rec["status"], "Match")

    # --- recovered file naming ---------------------------------------------------
    def test_recovered_file_keeps_extension(self):
        _, sec, _ = self._protect("sample.docx")
        rec = recover_and_verify_file(sec, self.priv, output_dir=self.out)
        self.assertTrue(rec["recovered_path"].endswith("recovered_sample.docx"))
        custom = os.path.join(self.out, "my_copy")  # no extension typed by the user
        rec = recover_and_verify_file(sec, self.priv, output_recovered_path=custom)
        self.assertTrue(rec["recovered_path"].endswith("my_copy.docx"))

    def test_original_name_cannot_escape_output_folder(self):
        _, sec, _ = self._protect("sample.txt")
        evil = _edit_package(sec, "original_name", lambda n: "../../evil.txt", os.path.join(self.out, "evil.sec"))
        folder = os.path.join(self.out, "safe")
        rec = recover_and_verify_file(evil, self.priv, output_dir=folder)
        self.assertEqual(os.path.dirname(rec["recovered_path"]), folder)

    # --- tampering vs errors -------------------------------------------------------
    def test_modified_ciphertext_gives_not_match(self):
        # flip a byte in the middle of the AES ciphertext: decryption works, hash differs
        _, sec, _ = self._protect("sample.docx")
        def flip(raw):
            raw[len(raw) // 2] ^= 0x01
        bad = _edit_package(sec, "ciphertext", flip, os.path.join(self.out, "t1.sec"))
        rec = recover_and_verify_file(bad, self.priv, output_dir=self.out)
        self.assertEqual(rec["status"], "Not Match")
        self.assertFalse(rec["is_match"])

    def test_modified_integrity_data_is_reported_as_error(self):
        _, sec, _ = self._protect("sample.txt")
        def flip(raw):
            raw[5] ^= 0x01
        bad = _edit_package(sec, "rsa_enc_hash", flip, os.path.join(self.out, "t2.sec"))
        with self.assertRaises(ProtectionError) as ctx:
            recover_and_verify_file(bad, self.priv, output_dir=self.out)
        self.assertEqual(ctx.exception.stage, "Integrity chain")

    def test_wrong_private_key_is_reported_as_error(self):
        _, sec, _ = self._protect("sample.txt")
        _, other_priv = generate_rsa_keys(os.path.join(self.tmp.name, "OtherKeys"))
        with self.assertRaises(ProtectionError) as ctx:
            recover_and_verify_file(sec, other_priv, output_dir=self.out)
        self.assertEqual(ctx.exception.stage, "File decryption")

    def test_invalid_package_is_reported_as_error(self):
        junk = os.path.join(self.out, "junk.sec")
        Path(junk).write_text("not json at all")
        with self.assertRaises(ProtectionError) as ctx:
            recover_and_verify_file(junk, self.priv, output_dir=self.out)
        self.assertEqual(ctx.exception.stage, "Package")

    # --- misc -------------------------------------------------------------------------
    def test_unsupported_extension_is_rejected(self):
        bad = os.path.join(self.out, "image.png")
        Path(bad).write_bytes(b"123")
        with self.assertRaises(ValueError):
            protect_file(bad, os.path.join(self.out, "x.sec"), self.pub, generate_symmetric_keys())

    def test_existing_rsa_keys_are_not_overwritten(self):
        self.assertTrue(rsa_keys_exist(self.keys_dir))
        with self.assertRaises(FileExistsError):
            generate_rsa_keys(self.keys_dir)


if __name__ == "__main__":
    result = unittest.main(verbosity=2, exit=False).result
    raise SystemExit(0 if result.wasSuccessful() else 1)
