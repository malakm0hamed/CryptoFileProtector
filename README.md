# Crypto File Protector

Secure file protection prototype (Principles of Cryptology project).
Supports `.txt`, `.docx`, `.pptx` (files are processed as raw binary).

## Setup
```
pip install -r requirements.txt
python gui_app.py        # graphical interface
python test_suite.py     # automated tests
python benchmark.py      # timing table for the Results slides
```
On first run the GUI creates an RSA-2048 key pair in `Keys/` (no keys are shipped with the project).
Keep `Keys/private_key.pem` secret: it is required to decrypt anything.

## How it works
**Confidentiality:** file -> AES-256-CBC -> ciphertext. The AES key is encrypted with RSA-OAEP (SHA-256).

**Integrity (required chain):** file -> SHA-256 -> DES-CBC -> AES-256-CBC -> RSA-OAEP.

**Decryption / verification:** RSA -> AES -> DES gives the original SHA-256. The recovered file
is hashed again and both hashes are compared: `Match` (authentic) or `Not Match` (modified).

All outputs are stored in one `.sec` file (JSON, binary fields in Base64):

| Field | Meaning |
|---|---|
| `ciphertext`, `file_iv` | AES-encrypted file and its IV |
| `enc_aes_key` | file AES key, encrypted with RSA |
| `des_cipher`, `des_iv` | DES-encrypted SHA-256 hash |
| `rsa_enc_hash`, `hash_aes_iv` | RSA-encrypted AES output of the integrity chain |
| `enc_hash_aes_key` | AES key of the integrity chain, encrypted with RSA |
| `enc_des_key` | DES key, encrypted with RSA |
| `original_name` | original file name (used to restore the extension) |

Three independent random keys are used (file AES key, integrity AES key, DES key); all three
are protected by RSA inside the package, so the `.sec` file + private key is all that is needed
to recover a file, even in a later session.

## Result statuses
* **Match** - decryption worked and both hashes are identical (file authentic).
* **Not Match** - decryption worked but the hashes differ (file was modified).
* **Error** - decryption could not complete (wrong private key, corrupted or invalid package).

## Project files
| File | Role |
|---|---|
| `gui_app.py` | GUI (encrypt tab, decrypt/verify tab, RSA key generation) |
| `main_controller.py` | `protect_file` / `recover_and_verify_file` |
| `hash_and_des.py` | file reading, SHA-256, DES |
| `confidentiality.py` | AES file encryption + RSA key protection |
| `integrity_forward.py` / `integrity_verify.py` | forward and reverse integrity chain |
| `rsa_utils.py`, `key_manager.py`, `packager.py` | RSA helpers, key generation, `.sec` format |
| `test_suite.py`, `benchmark.py` | tests and timing |

## Limitations (for the Discussion slide)
* DES has a 56-bit key and is considered broken; it is used because the project requires it.
* AES-CBC does not authenticate the ciphertext. Modification is detected through the SHA-256
  chain, but an authenticated mode (AES-GCM) or an HMAC would detect it earlier.
* The integrity data and the file live in the same package, and anyone holding the public key can
  create a valid package. There is no digital signature, so authenticity of *who* created the
  file is not proven (future work: RSA-PSS signature of the hash).
* RSA private key is stored unencrypted in a PEM file (future work: password-protected key).
* The whole file is loaded in memory (fine for documents, not for multi-GB files).
