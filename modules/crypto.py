"""
crypto.py - Fernet symmetric encryption for metadata
"""
import os
import json
import base64
from cryptography.fernet import Fernet, InvalidToken

# Fixed key stored alongside sealed images; in production this would be a secrets manager
_KEY_FILE = os.path.join(os.path.dirname(__file__), ".seal_key")


def load_or_create_key() -> bytes:
    """Load persistent Fernet key or generate a new one."""
    if os.path.exists(_KEY_FILE):
        with open(_KEY_FILE, "rb") as f:
            return f.read().strip()
    key = Fernet.generate_key()
    with open(_KEY_FILE, "wb") as f:
        f.write(key)
    return key


def get_fernet() -> Fernet:
    return Fernet(load_or_create_key())


def encrypt_metadata(metadata: dict) -> bytes:
    """
    Serialize metadata dict to JSON and encrypt with Fernet.
    Returns raw encrypted bytes.
    """
    f = get_fernet()
    payload = json.dumps(metadata, ensure_ascii=False).encode("utf-8")
    return f.encrypt(payload)


def decrypt_metadata(encrypted_bytes: bytes) -> dict:
    """
    Decrypt Fernet-encrypted bytes and deserialize JSON.
    Raises InvalidToken on failure.
    """
    f = get_fernet()
    payload = f.decrypt(encrypted_bytes)
    return json.loads(payload.decode("utf-8"))


def encrypt_to_b64(metadata: dict) -> str:
    """Encrypt metadata and return base64 string safe for embedding."""
    raw = encrypt_metadata(metadata)
    return base64.b64encode(raw).decode("ascii")


def decrypt_from_b64(b64_str: str) -> dict:
    """Decode base64 and decrypt back to metadata dict."""
    raw = base64.b64decode(b64_str.encode("ascii"))
    return decrypt_metadata(raw)
