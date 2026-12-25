from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

from rsa_utils import rsa_encrypt


def encrypt_hash_chain(hash_des_cipher: bytes, hash_aes_key: bytes, pub_key_path: str) -> dict:
    """
    Integrity chain (after SHA-256 -> DES):  DES cipher -> AES-256-CBC -> RSA-OAEP.
    A dedicated AES key (hash_aes_key) is used here, separate from the file key.
    """
    hash_aes_iv = get_random_bytes(16)

    # AES layer (40-byte DES cipher -> 48 bytes after padding)
    cipher_aes = AES.new(hash_aes_key, AES.MODE_CBC, hash_aes_iv)
    hash_aes_cipher = cipher_aes.encrypt(pad(hash_des_cipher, AES.block_size))

    # RSA layer: encrypts the AES output directly, and protects the AES key itself
    rsa_enc_hash = rsa_encrypt(hash_aes_cipher, pub_key_path)
    enc_hash_aes_key = rsa_encrypt(hash_aes_key, pub_key_path)

    return {
        "rsa_enc_hash": rsa_enc_hash,
        "hash_aes_iv": hash_aes_iv,
        "hash_aes_cipher": hash_aes_cipher,
        "enc_hash_aes_key": enc_hash_aes_key,
    }
