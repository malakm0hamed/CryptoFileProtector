import hashlib

from Crypto.Cipher import DES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def read_file_binary(file_path: str) -> bytes:
    with open(file_path, "rb") as file:
        return file.read()


def compute_sha256(file_bytes: bytes) -> bytes:
    return hashlib.sha256(file_bytes).digest()


def des_encrypt_hash(hash_bytes: bytes, des_key: bytes) -> dict:
    iv = get_random_bytes(8)
    cipher = DES.new(des_key, DES.MODE_CBC, iv)
    encrypted_hash = cipher.encrypt(pad(hash_bytes, DES.block_size))
    return {"des_cipher": encrypted_hash, "des_iv": iv}


def des_decrypt_hash(des_cipher: bytes, des_key: bytes, des_iv: bytes) -> bytes:
    cipher = DES.new(des_key, DES.MODE_CBC, des_iv)
    return unpad(cipher.decrypt(des_cipher), DES.block_size)
