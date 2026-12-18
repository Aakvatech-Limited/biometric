import os
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app import store
from app.services import device_secrets as secrets
from app.services import zk_encrypted as encrypted
from app.services import zk_service as service


class DeviceProtocolTests(unittest.TestCase):
    def test_existing_device_defaults(self):
        device = store.Device({"id": 1})
        self.assertEqual(device.communication_protocol, "legacy")
        self.assertEqual(service.device_options(device)["communication_key"], "0")
        self.assertNotIn("communication_key_encrypted", device.to_dict())

    def test_key_ciphertext_and_blank_legacy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(secrets, "KEY_FILE", Path(tmp) / "key"), patch.dict(os.environ, {"BIOMETRIC_DEVICE_SECRET_KEY": ""}):
            token = secrets.seal("001234")
            self.assertNotIn("001234", token)
            self.assertEqual(secrets.unseal(token), "001234")
            device = store.Device({"id": 1, "communication_key_encrypted": token})
            self.assertNotIn(token, str(device.to_dict()))
            self.assertEqual(service.device_options(device)["communication_key"], "001234")
            with self.assertRaises(ValueError):
                secrets.unseal("broken")

    @patch.object(service, "LegacyProbe")
    def test_legacy_read_only(self, factory):
        conn = factory.return_value.connect.return_value
        conn.tcp = True
        conn.get_attendance.return_value = [SimpleNamespace(user_id="001", timestamp=datetime(2026, 1, 1), punch=1, status=15)]
        rows = service.pull_attendance("192.0.2.1", communication_key="123")
        self.assertEqual(rows[0]["punch"], "OUT")
        self.assertEqual(rows[0]["user_id"], "001")
        self.assertEqual(factory.call_args.kwargs["password"], 123)
        conn.disable_device.assert_not_called()
        conn.enable_device.assert_not_called()
        conn.disconnect.assert_called_once()

    @patch.object(service, "run_encrypted")
    @patch.object(service, "LegacyProbe")
    def test_auto_switches_only_on_challenge(self, factory, new):
        factory.return_value.connect.side_effect = service.EncryptedChallenge()
        new.return_value = [{"user_id": "001", "timestamp": datetime(2026, 1, 1), "punch": 0, "status": 15}]
        result = service.pull_attendance("192.0.2.1", protocol="auto", terminal_sn="TEST", communication_key="00123")
        self.assertEqual(result[0]["punch"], "IN")
        new.assert_called_once_with("192.0.2.1", 4370, 10, "00123", "TEST", download=True)
        factory.return_value._ZK__sock.close.assert_called_once()

    @patch.object(service, "run_encrypted")
    @patch.object(service, "LegacyProbe")
    def test_no_fallback_on_rejection(self, factory, new):
        factory.return_value.connect.side_effect = RuntimeError("Unauthenticated")
        result = service.test_connection("192.0.2.1", protocol="auto")
        self.assertFalse(result["success"])
        new.assert_not_called()

    @patch.object(service, "run_encrypted")
    def test_encrypted_requires_serial_and_tcp(self, new):
        self.assertFalse(service.test_connection("192.0.2.1", protocol="encrypted")["success"])
        self.assertFalse(service.test_connection("192.0.2.1", protocol="encrypted", terminal_sn="TEST", transport="udp")["success"])
        new.assert_not_called()

    @patch.object(service.ZK, "_ZK__send_command", create=True)
    def test_only_initial_6001_triggers_switch(self, send):
        probe = service.LegacyProbe("192.0.2.1")
        try:
            send.return_value = {"code": 6001, "status": False}
            with self.assertRaises(service.EncryptedChallenge):
                probe._ZK__send_command(1000)
            self.assertEqual(probe._ZK__send_command(1102)["code"], 6001)
        finally:
            probe._ZK__sock.close()

    def test_backend_integrity_fail_closed(self):
        encrypted._load_reviewed.cache_clear()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"BIOMETRIC_ENCRYPTED_READER_DIR": tmp}):
            (Path(tmp) / "reader_crypto.py").write_text("unreviewed")
            with self.assertRaisesRegex(RuntimeError, "integrity"):
                encrypted.backend()

    def test_encrypted_capture_and_datetime(self):
        events = []
        class Reader:
            def __init__(self, sock, ip, serial):
                self.authenticated = self.negotiated = False
            def request(self, command, payload=b"", plain=False):
                return 6001, b""
            def connect(self, key):
                self.request(1000)
                self.authenticated = self.negotiated = True
                events.append(key)
            def attendance(self):
                encrypted._collect(b"", [{"user_id": "001", "timestamp": "2026-12-03T14:01:13", "punch": 0, "verify_mode": 15}], 40, 1, 1, "", "", "")
            def close(self):
                events.append("closed")
        with patch.object(encrypted, "backend", return_value=SimpleNamespace(Reader=Reader)), patch.object(encrypted.socket, "create_connection"):
            result = encrypted.run_encrypted("192.0.2.1", 4370, 5, "00123", "TEST", download=True)
        self.assertEqual(result[0]["timestamp"], datetime(2026, 12, 3, 14, 1, 13))
        self.assertEqual(events, ["00123", "closed"])
        self.assertIsNone(encrypted._capture.get())


if __name__ == "__main__":
    unittest.main()
