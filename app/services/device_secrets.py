"""Protect device keys in config.json using a separate local Fernet key."""
import os
import threading
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

_lock = threading.Lock()
KEY_FILE = Path(__file__).resolve().parents[2] / ".device-secrets.key"


def validate_key(value):
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal() or len(value) > 10 or int(value) >= 2**32:
        raise ValueError("Communication key must be a numeric value between 0 and 4294967295.")
    return value


def _cipher(create=False):
    # Allows administrators to keep the master key in their service secret store.
    supplied = os.environ.get("BIOMETRIC_DEVICE_SECRET_KEY")
    if supplied:
        return Fernet(supplied.encode("ascii"))
    with _lock:
        if create and not KEY_FILE.exists():
            try:
                fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "wb") as f:
                    f.write(Fernet.generate_key())
        try:
            if os.name != "nt" and KEY_FILE.stat().st_mode & 0o077:
                raise ValueError("Device secret key file permissions must be 0600.")
            return Fernet(KEY_FILE.read_bytes())
        except FileNotFoundError as exc:
            raise ValueError("Device secret master key is missing. Restore it before syncing.") from exc


def seal(value):
    return _cipher(create=True).encrypt(validate_key(value).encode("ascii")).decode("ascii")


def unseal(token):
    if not token:
        return "0"  # backward compatibility for existing legacy configuration
    try:
        return validate_key(_cipher().decrypt(token.encode("ascii")).decode("ascii"))
    except (InvalidToken, UnicodeError) as exc:
        raise ValueError("Unable to decrypt device communication key. Check the master key.") from exc
