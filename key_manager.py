import os

from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_KEYS_DIR = os.path.join(BASE_DIR, "Keys")
PUBLIC_KEY_NAME = "public_key.pem"
PRIVATE_KEY_NAME = "private_key.pem"


def key_paths(keys_dir: str = DEFAULT_KEYS_DIR) -> tuple[str, str]:
    """Returns (public_key_path, private_key_path) without touching the disk."""
    return (
        os.path.join(keys_dir, PUBLIC_KEY_NAME),
        os.path.join(keys_dir, PRIVATE_KEY_NAME),
    )


def rsa_keys_exist(keys_dir: str = DEFAULT_KEYS_DIR) -> bool:
    pub, priv = key_paths(keys_dir)
    return os.path.isfile(pub) and os.path.isfile(priv)


def generate_rsa_keys(keys_dir: str = DEFAULT_KEYS_DIR, overwrite: bool = False) -> tuple[str, str]:
    """
    Generates an RSA-2048 key pair inside keys_dir.
    Refuses to replace existing keys unless overwrite=True, because files
    protected with the old public key could no longer be decrypted.
    """
    if rsa_keys_exist(keys_dir) and not overwrite:
        raise FileExistsError(f"RSA keys already exist in: {keys_dir}")

    os.makedirs(keys_dir, exist_ok=True)
    public_key_path, private_key_path = key_paths(keys_dir)

    key = RSA.generate(2048)

    with open(private_key_path, "wb") as f:
        f.write(key.export_key())
    try:
        os.chmod(private_key_path, 0o600)
    except OSError:
        pass  # not supported on every platform (e.g. Windows)

    with open(public_key_path, "wb") as f:
        f.write(key.publickey().export_key())

    return public_key_path, private_key_path


def generate_symmetric_keys() -> dict:
    """
    aes_key      : 32 bytes, encrypts the original file (AES-256)
    hash_aes_key : 32 bytes, AES layer of the integrity chain (separate from aes_key)
    des_key      : 8 bytes, DES layer of the integrity chain
    All three are protected with RSA inside the .sec package.
    """
    return {
        "aes_key": get_random_bytes(32),
        "hash_aes_key": get_random_bytes(32),
        "des_key": get_random_bytes(8),
    }
