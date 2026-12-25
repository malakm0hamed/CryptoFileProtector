# Author: Rovana Sameh Samy
# Module: integrity_verify.py - Reverse integrity chain (RSA -> AES -> DES) & SHA-256 verification
import hmac

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

from hash_and_des import compute_sha256, des_decrypt_hash
from rsa_utils import rsa_decrypt


def decrypt_hash_chain_detailed(
    rsa_enc_hash: bytes,
    hash_aes_iv: bytes,
    enc_hash_aes_key: bytes,
    des_iv: bytes,
    des_key: bytes,
    priv_key_path: str,
) -> dict:
    """
    Reverse chain, returning the output of every stage:
      1. RSA-decrypt rsa_enc_hash        -> hash_aes_cipher
      2. RSA-decrypt enc_hash_aes_key    -> AES key of the integrity chain
      3. AES-CBC decrypt + unpad         -> des_cipher
      4. DES-CBC decrypt + unpad         -> original SHA-256 digest
    """
    hash_aes_cipher = rsa_decrypt(rsa_enc_hash, priv_key_path)
    hash_aes_key = rsa_decrypt(enc_hash_aes_key, priv_key_path)

    aes_cipher = AES.new(hash_aes_key, AES.MODE_CBC, hash_aes_iv)
    des_cipher = unpad(aes_cipher.decrypt(hash_aes_cipher), AES.block_size)

    original_hash = des_decrypt_hash(des_cipher, des_key, des_iv)
    if len(original_hash) != 32:
        raise ValueError("Recovered value is not a SHA-256 digest (32 bytes).")

    return {
        "hash_aes_cipher": hash_aes_cipher,
        "des_cipher": des_cipher,
        "original_hash": original_hash,
    }


def decrypt_hash_chain(rsa_enc_hash, hash_aes_iv, enc_hash_aes_key, des_iv, des_key, priv_key_path) -> bytes:
    return decrypt_hash_chain_detailed(
        rsa_enc_hash, hash_aes_iv, enc_hash_aes_key, des_iv, des_key, priv_key_path
    )["original_hash"]


def verify_file_integrity(
    recovered_file_bytes: bytes,
    rsa_enc_hash: bytes,
    hash_aes_iv: bytes,
    enc_hash_aes_key: bytes,
    des_iv: bytes,
    des_key: bytes,
    priv_key_path: str,
) -> dict:
    """Recovers the original hash, hashes the recovered file, and compares both."""
    chain = decrypt_hash_chain_detailed(
        rsa_enc_hash, hash_aes_iv, enc_hash_aes_key, des_iv, des_key, priv_key_path
    )
    original_hash = chain["original_hash"]
    recovered_hash = compute_sha256(recovered_file_bytes)
    is_match = hmac.compare_digest(original_hash, recovered_hash)

    return {
        "status": "Match" if is_match else "Not Match",
        "is_match": is_match,
        "original_hash_hex": original_hash.hex(),
        "recovered_hash_hex": recovered_hash.hex(),
        "hash_aes_cipher_hex": chain["hash_aes_cipher"].hex(),
        "des_cipher_hex": chain["des_cipher"].hex(),
    }
