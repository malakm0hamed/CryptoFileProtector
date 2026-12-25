"""Small RSA helpers shared by every module (RSA-OAEP with SHA-256)."""
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA


def _load_key(path: str):
    with open(path, "rb") as f:
        return RSA.import_key(f.read())


def rsa_encrypt(data: bytes, pub_key_path: str) -> bytes:
    cipher = PKCS1_OAEP.new(_load_key(pub_key_path), hashAlgo=SHA256)
    return cipher.encrypt(data)


def rsa_decrypt(data: bytes, priv_key_path: str) -> bytes:
    cipher = PKCS1_OAEP.new(_load_key(priv_key_path), hashAlgo=SHA256)
    return cipher.decrypt(data)
