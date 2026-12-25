from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

from rsa_utils import rsa_encrypt, rsa_decrypt


def encrypt_file_aes_rsa(file_bytes: bytes, aes_key: bytes, pub_key_path: str) -> dict:
    """File confidentiality: AES-256-CBC encrypts the file, RSA protects the AES key."""
    file_iv = get_random_bytes(16)
    aes_cipher = AES.new(aes_key, AES.MODE_CBC, file_iv)
    ciphertext = aes_cipher.encrypt(pad(file_bytes, AES.block_size))
    enc_aes_key = rsa_encrypt(aes_key, pub_key_path)

    return {"ciphertext": ciphertext, "enc_aes_key": enc_aes_key, "file_iv": file_iv}


def decrypt_file_aes_rsa(ciphertext: bytes, enc_aes_key: bytes, file_iv: bytes, priv_key_path: str) -> bytes:
    aes_key = rsa_decrypt(enc_aes_key, priv_key_path)
    aes_cipher = AES.new(aes_key, AES.MODE_CBC, file_iv)
    return unpad(aes_cipher.decrypt(ciphertext), AES.block_size)
