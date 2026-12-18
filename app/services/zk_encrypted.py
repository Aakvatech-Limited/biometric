"""Adapter for an independently installed, reviewed experimental reader backend.

No upstream source is redistributed. Only the pinned, reviewed source is loaded
from a local administrator-selected directory. The caller must have permission
to use that source. No downloads, exports, or device settings changes occur.
"""
import hashlib
import importlib.machinery
import importlib.util
import os
import socket
import sys
import threading
from contextvars import ContextVar
from datetime import datetime
from functools import lru_cache
from pathlib import Path

REVIEWED_COMMIT = "700d6d383cacbe71c11280e5d0d46dcb6bb58cf7"
BLOBS = {
    "reader_crypto.py": "16f9b6abc1324517bcc35e8aae04cedeb95255e3",
    "reader_client.py": "d5a0b5c6f1f0a57b38360e1da4e735c716d6f274",
}
_capture = ContextVar("attendance_capture", default=None)
_load_lock = threading.Lock()


def _collect(data, records, width, before, after, host, serial, output_dir):
    result = _capture.get()
    if result is None:
        raise RuntimeError("Attendance download has no active capture.")
    if len(records) != before or after < before:
        raise ValueError("Attendance count changed or is inconsistent.")
    result["records"].extend(records)
    result["completed"] = True


@lru_cache(maxsize=1)
def _load_reviewed():
    setting = os.environ.get("BIOMETRIC_ENCRYPTED_READER_DIR")
    if not setting:
        raise RuntimeError(
            "Encrypted reader backend not configured. See README: set BIOMETRIC_ENCRYPTED_READER_DIR "
            "to the approved local source directory."
        )
    root = Path(setting)
    verified = {}
    for name, expected in BLOBS.items():
        try:
            raw = (root / name).read_bytes()
        except OSError as exc:
            raise RuntimeError(f"Encrypted reader backend missing {name}. See README.") from exc
        digest = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        if digest != expected:
            raise RuntimeError(f"Encrypted reader source integrity check failed: {name}.")
        verified[name] = raw
    # The reviewed reader uses a local absolute import. Temporarily register
    # its dependency during import, and restore any preexisting module.
    saved = sys.modules.get("reader_crypto")
    try:
        modules = {}
        for name, raw in verified.items():
            short = Path(name).stem
            module = importlib.util.module_from_spec(importlib.machinery.ModuleSpec(short, loader=None))
            module.__file__ = str(root / name)
            if short == "reader_crypto":
                sys.modules[short] = module
            # Compile verified bytes directly instead of loading cached bytecode.
            exec(compile(raw, module.__file__, "exec"), module.__dict__)
            modules[short] = module
    finally:
        if saved is None:
            sys.modules.pop("reader_crypto", None)
        else:
            sys.modules["reader_crypto"] = saved
    client = modules["reader_client"]
    client.save_export = _collect
    return client


def backend():
    with _load_lock:
        return _load_reviewed()


def run_encrypted(ip, port, timeout, key, serial, *, download):
    if not serial:
        raise ValueError("Terminal serial number is required for encrypted standalone communication.")
    client = backend()

    class EncryptedOnlyReader(client.Reader):
        def request(self, command, payload=b"", plain=False):
            response = super().request(command, payload, plain)
            if command == 1000 and response[0] != 6001:
                raise RuntimeError(f"Expected encrypted standalone challenge 6001; received {response[0]}.")
            return response

    with socket.create_connection((ip, port), timeout=timeout) as sock:
        reader = EncryptedOnlyReader(sock, ip, serial)
        try:
            reader.connect(key)
            if not reader.authenticated or not reader.negotiated:
                raise RuntimeError("Encrypted authentication was not established.")
            if not download:
                return {
                    "serialnumber": serial, "protocol": "encrypted", "transport": "tcp",
                    "attendance_count": reader.count(),
                    "firmware_version": None, "platform": None,
                }
            captured = {"records": [], "completed": False}
            token = _capture.set(captured)
            try:
                reader.attendance()
            finally:
                _capture.reset(token)
            if not captured["completed"]:
                raise RuntimeError("Attendance transfer did not complete.")
            return [
                {"user_id": str(row["user_id"]),
                 "timestamp": datetime.fromisoformat(row["timestamp"]),
                 "punch": row["punch"], "status": row["verify_mode"]}
                for row in captured["records"]
            ]
        finally:
            reader.close()
