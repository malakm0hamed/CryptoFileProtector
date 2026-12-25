import base64
import json

BYTES_FIELDS = {
    "ciphertext", "file_iv", "enc_aes_key",
    "des_cipher", "des_iv", "enc_des_key",
    "rsa_enc_hash", "hash_aes_iv", "enc_hash_aes_key",
}


def pack_to_sec_file(data_dict: dict, output_path: str) -> str:
    """Converts binary values to Base64 strings and saves the package as JSON (.sec)."""
    packed = {
        key: base64.b64encode(value).decode("utf-8") if isinstance(value, bytes) else value
        for key, value in data_dict.items()
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(packed, f, indent=4)
    return output_path


def unpack_from_sec_file(sec_path: str) -> dict:
    """Reads a .sec JSON file and decodes the Base64 fields back to bytes."""
    with open(sec_path, "r", encoding="utf-8") as f:
        packed = json.load(f)
    if not isinstance(packed, dict):
        raise ValueError("Package root must be a JSON object.")

    unpacked = {}
    for key, value in packed.items():
        if key in BYTES_FIELDS and isinstance(value, str):
            unpacked[key] = base64.b64decode(value.encode("utf-8"), validate=True)
        else:
            unpacked[key] = value
    return unpacked
