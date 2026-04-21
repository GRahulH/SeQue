"""
SeQue – Security Module
========================
Industrial-grade local encryption layer built on top of the
``cryptography`` library.

Key Design Decisions
--------------------
* **PBKDF2-HMAC-SHA256** with 600 000 iterations derives a 256-bit Fernet
  key from the user's master password.  A random 16-byte salt is persisted
  once and reused across sessions.
* A **verification tag** (HMAC-SHA256 of a fixed sentinel) is stored so the
  app can verify the master password **without** ever storing it in plaintext.
* All secrets on disk live in a single ``vault.key`` JSON file inside the
  data directory.
* Fernet provides AES-128-CBC encryption **plus** HMAC-SHA256 authentication
  in one shot — tamper-proof by design.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# ---------------------------------------------------------------------------
#  Constants
# ---------------------------------------------------------------------------
_ITERATIONS = 600_000                       # OWASP 2024 recommendation
_SALT_LENGTH = 16                           # 128-bit salt
_SENTINEL = b"SEQUE_MASTER_OK"              # used for password verification
_KEY_FILE = "vault.key"

# ---------------------------------------------------------------------------
#  Internal helpers
# ---------------------------------------------------------------------------

def _data_dir() -> Path:
    """Return (and lazily create) the local data directory next to this file."""
    d = Path(__file__).resolve().parent / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _key_file_path() -> Path:
    return _data_dir() / _KEY_FILE


def _derive_fernet_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 32-byte URL-safe-base64 Fernet key from master password + salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=_ITERATIONS,
        backend=default_backend(),
    )
    raw = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


def _compute_verification_tag(fernet_key: bytes) -> str:
    """HMAC-SHA256 of a known sentinel, hex-encoded."""
    return hmac.new(fernet_key, _SENTINEL, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
#  Public API
# ---------------------------------------------------------------------------

def vault_exists() -> bool:
    """Return ``True`` if the vault key file has already been initialised."""
    return _key_file_path().exists()


def initialise_vault(master_password: str) -> None:
    """
    Create a new vault key file.

    * Generates a cryptographically random salt.
    * Derives a Fernet key from the master password.
    * Stores *salt* and a *verification tag* (NOT the password or key).

    Raises ``FileExistsError`` if the vault was already initialised.
    """
    kf = _key_file_path()
    if kf.exists():
        raise FileExistsError("Vault already initialised. Delete vault.key to reset.")

    salt = secrets.token_bytes(_SALT_LENGTH)
    fernet_key = _derive_fernet_key(master_password, salt)
    tag = _compute_verification_tag(fernet_key)

    payload = {
        "salt": base64.b64encode(salt).decode(),
        "verification_tag": tag,
    }
    kf.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def unlock_vault(master_password: str) -> Optional[bytes]:
    """
    Attempt to unlock the vault with the given master password.

    Returns the Fernet key (bytes) on success, or ``None`` if the password
    is incorrect.  Raises ``FileNotFoundError`` if no vault exists.
    """
    kf = _key_file_path()
    if not kf.exists():
        raise FileNotFoundError("No vault found. Please create one first.")

    data = json.loads(kf.read_text(encoding="utf-8"))
    salt = base64.b64decode(data["salt"])
    stored_tag = data["verification_tag"]

    fernet_key = _derive_fernet_key(master_password, salt)
    computed_tag = _compute_verification_tag(fernet_key)

    if not hmac.compare_digest(stored_tag, computed_tag):
        return None                          # wrong password – constant-time check

    return fernet_key


def encrypt(plaintext: str, fernet_key: bytes) -> str:
    """
    Encrypt a UTF-8 string and return a URL-safe base64 token (str).

    Fernet guarantees:
    * AES-128-CBC encryption
    * HMAC-SHA256 authentication (encrypt-then-MAC)
    * Embedded timestamp (useful for key-rotation policies)
    """
    f = Fernet(fernet_key)
    return f.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt(token: str, fernet_key: bytes) -> str:
    """
    Decrypt a Fernet token back to the original plaintext string.

    Raises ``cryptography.fernet.InvalidToken`` on tampered or wrong-key data.
    """
    f = Fernet(fernet_key)
    return f.decrypt(token.encode("utf-8")).decode("utf-8")


def change_master_password(
    old_password: str,
    new_password: str,
    re_encrypt_callback=None,
) -> bool:
    """
    Re-key the vault with a new master password.

    1. Verify the old password.
    2. Generate a new salt + derive new key.
    3. Optionally invoke ``re_encrypt_callback(old_key, new_key)`` so the
       caller can re-encrypt every stored password.
    4. Persist the new salt + verification tag.

    Returns ``True`` on success, ``False`` if the old password was wrong.
    """
    old_key = unlock_vault(old_password)
    if old_key is None:
        return False

    new_salt = secrets.token_bytes(_SALT_LENGTH)
    new_key = _derive_fernet_key(new_password, new_salt)
    new_tag = _compute_verification_tag(new_key)

    if re_encrypt_callback:
        re_encrypt_callback(old_key, new_key)

    payload = {
        "salt": base64.b64encode(new_salt).decode(),
        "verification_tag": new_tag,
    }
    _key_file_path().write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return True
