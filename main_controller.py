import os

from confidentiality import encrypt_file_aes_rsa, decrypt_file_aes_rsa
from hash_and_des import read_file_binary, compute_sha256, des_encrypt_hash
from integrity_forward import encrypt_hash_chain
from integrity_verify import verify_file_integrity
from packager import pack_to_sec_file, unpack_from_sec_file
from rsa_utils import rsa_encrypt, rsa_decrypt

FORMAT_VERSION = 2
SUPPORTED_EXTENSIONS = (".txt", ".docx", ".pptx")
REQUIRED_FIELDS = (
    "original_name", "ciphertext", "file_iv", "enc_aes_key",
    "des_cipher", "des_iv", "enc_des_key",
    "rsa_enc_hash", "hash_aes_iv", "enc_hash_aes_key",
)


class ProtectionError(Exception):
    """
    Raised when decryption cannot be completed (wrong private key, corrupted or
    modified package, invalid file). This is different from a hash mismatch:
    "Not Match" means decryption worked but the file hash differs.
    """

    def __init__(self, stage: str, reason: str):
        super().__init__(f"{stage}: {reason}")
        self.stage = stage
        self.reason = reason


def protect_file(input_path: str, output_sec_path: str, pub_key_path: str, keys: dict) -> dict:
    ext = os.path.splitext(input_path)[1].lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"Unsupported file type '{ext or '(none)'}'. Supported: {', '.join(SUPPORTED_EXTENSIONS)}"
        )

    file_bytes = read_file_binary(input_path)

    # Integrity path: SHA-256 -> DES -> AES -> RSA
    file_hash = compute_sha256(file_bytes)
    des_result = des_encrypt_hash(file_hash, keys["des_key"])
    chain = encrypt_hash_chain(des_result["des_cipher"], keys["hash_aes_key"], pub_key_path)

    # Confidentiality path: AES (file) + RSA (AES key)
    enc_result = encrypt_file_aes_rsa(file_bytes, keys["aes_key"], pub_key_path)

    # The DES key travels inside the package, protected by RSA
    enc_des_key = rsa_encrypt(keys["des_key"], pub_key_path)

    package = {
        "format_version": FORMAT_VERSION,
        "original_name": os.path.basename(input_path),
        "ciphertext": enc_result["ciphertext"],
        "file_iv": enc_result["file_iv"],
        "enc_aes_key": enc_result["enc_aes_key"],
        "des_cipher": des_result["des_cipher"],
        "des_iv": des_result["des_iv"],
        "enc_des_key": enc_des_key,
        "rsa_enc_hash": chain["rsa_enc_hash"],
        "hash_aes_iv": chain["hash_aes_iv"],
        "enc_hash_aes_key": chain["enc_hash_aes_key"],
    }
    pack_to_sec_file(package, output_sec_path)

    return {
        "output_sec_path": output_sec_path,
        "original_name": package["original_name"],
        "file_size": len(file_bytes),
        "ciphertext": enc_result["ciphertext"],
        "stages": {
            "sha256": file_hash.hex(),
            "des_cipher": des_result["des_cipher"].hex(),
            "aes_cipher": chain["hash_aes_cipher"].hex(),
            "rsa_cipher": chain["rsa_enc_hash"].hex(),
            "enc_aes_key": enc_result["enc_aes_key"].hex(),
        },
    }


def _safe_name(name) -> str:
    """The name inside a .sec file is untrusted input: keep only the last path part."""
    cleaned = os.path.basename(str(name).replace("\\", "/")).strip()
    return cleaned if cleaned not in ("", ".", "..") else "recovered_file"


def recover_and_verify_file(
    sec_path: str,
    priv_key_path: str,
    output_recovered_path: str | None = None,
    output_dir: str | None = None,
    des_key: bytes | None = None,
) -> dict:
    """
    Unpacks a .sec file, decrypts the original file (RSA -> AES), recovers the original
    SHA-256 (RSA -> AES -> DES), hashes the recovered file and compares both hashes.

    des_key is optional: by default the DES key is recovered from the package with
    the RSA private key.
    Raises ProtectionError if a decryption stage fails.
    """
    try:
        unpacked = unpack_from_sec_file(sec_path)
    except Exception as error:
        raise ProtectionError("Package", f"Not a valid .sec file ({type(error).__name__}).") from error

    missing = [field for field in REQUIRED_FIELDS if field not in unpacked]
    if missing:
        raise ProtectionError("Package", f"Missing fields: {', '.join(missing)}")

    try:
        recovered_bytes = decrypt_file_aes_rsa(
            ciphertext=unpacked["ciphertext"],
            enc_aes_key=unpacked["enc_aes_key"],
            file_iv=unpacked["file_iv"],
            priv_key_path=priv_key_path,
        )
    except Exception as error:
        raise ProtectionError(
            "File decryption",
            "Could not decrypt the file. The private key does not match, or the package is corrupted/modified.",
        ) from error

    try:
        if des_key is None:
            des_key = rsa_decrypt(unpacked["enc_des_key"], priv_key_path)
        verification = verify_file_integrity(
            recovered_file_bytes=recovered_bytes,
            rsa_enc_hash=unpacked["rsa_enc_hash"],
            hash_aes_iv=unpacked["hash_aes_iv"],
            enc_hash_aes_key=unpacked["enc_hash_aes_key"],
            des_iv=unpacked["des_iv"],
            des_key=des_key,
            priv_key_path=priv_key_path,
        )
    except Exception as error:
        raise ProtectionError(
            "Integrity chain",
            "Could not decrypt the integrity information (RSA -> AES -> DES). "
            "The key is wrong or the integrity data is corrupted/modified.",
        ) from error

    # Output path: use the original name (and extension) stored in the package
    safe_name = _safe_name(unpacked["original_name"])
    original_ext = os.path.splitext(safe_name)[1]
    if output_recovered_path:
        recovered_path = output_recovered_path
        if original_ext and not os.path.splitext(recovered_path)[1]:
            recovered_path += original_ext
    else:
        folder = output_dir or os.path.dirname(os.path.abspath(sec_path))
        recovered_path = os.path.join(folder, "recovered_" + safe_name)

    out_dir = os.path.dirname(recovered_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(recovered_path, "wb") as f:
        f.write(recovered_bytes)

    return {
        "status": verification["status"],
        "is_match": verification["is_match"],
        "original_name": safe_name,
        "recovered_path": recovered_path,
        "original_hash_hex": verification["original_hash_hex"],
        "recovered_hash_hex": verification["recovered_hash_hex"],
        "stages": {
            "rsa_cipher": unpacked["rsa_enc_hash"].hex(),
            "aes_cipher": verification["hash_aes_cipher_hex"],
            "des_cipher": verification["des_cipher_hex"],
        },
    }
