"""Read-only direct ZKTeco attendance service, with legacy and encrypted SDK paths."""
import logging
from contextlib import contextmanager

from zk import ZK

from app.services.device_secrets import validate_key
from app.services.zk_encrypted import run_encrypted

logger = logging.getLogger(__name__)

PUNCH_MAP = {0: "IN", 1: "OUT", 4: "BREAK-OUT", 5: "BREAK-IN", 255: "AUTO"}
PROTOCOLS = ("auto", "legacy", "encrypted")
TRANSPORTS = ("auto", "tcp", "udp")


class EncryptedChallenge(Exception):
    """Raised only for an actual 6001 response to CMD_CONNECT."""


class LegacyProbe(ZK):
    # pyzk 0.9 does not expose connection response codes publicly.
    # Override the pinned library's private send hook, never its crypto.
    def _ZK__send_command(self, command, command_string=b"", response_size=8):
        result = super()._ZK__send_command(command, command_string, response_size)
        if command == 1000 and result.get("code") == 6001:
            raise EncryptedChallenge("Device requires encrypted standalone authentication.")
        return result


def validate_options(protocol, transport, timeout, serial, key):
    if protocol not in PROTOCOLS or transport not in TRANSPORTS:
        raise ValueError("Invalid communication protocol or transport.")
    if not 1 <= timeout <= 120:
        raise ValueError("Connection timeout must be between 1 and 120 seconds.")
    if protocol == "encrypted" and (transport == "udp" or not serial):
        raise ValueError("Encrypted standalone requires TCP and the terminal serial number.")
    if serial and (not serial.isascii() or not all(c.isalnum() or c in "-_." for c in serial)):
        raise ValueError("Invalid terminal serial number.")
    return validate_key(key)


@contextmanager
def legacy_connection(ip, port, timeout, key, transport, serial):
    zk = LegacyProbe(ip, port=port, timeout=timeout, password=int(key),
                     force_udp=transport == "udp", ommit_ping=True, verbose=False)
    conn = None
    try:
        if transport == "tcp" and zk.helper.test_tcp() != 0:
            raise ConnectionError("TCP port unavailable.")
        conn = zk.connect()
        if transport == "tcp" and not conn.tcp:
            raise ConnectionError("TCP requested but legacy client selected UDP.")
        if serial and conn.get_serialnumber() != serial:
            raise ValueError("Reader serial mismatch.")
        yield conn
    finally:
        try:
            if conn is not None:
                conn.disconnect()
        finally:
            # pyzk may leave its socket open on rejected connections.
            sock = getattr(zk, "_ZK__sock", None)
            if sock is not None:
                sock.close()


def _operate(ip, port, timeout, communication_key, protocol, terminal_sn, transport, download):
    key = validate_options(protocol, transport, timeout, terminal_sn, communication_key)
    if protocol == "encrypted":
        return run_encrypted(ip, port, timeout, key, terminal_sn, download=download)
    try:
        with legacy_connection(ip, port, timeout, key, transport, terminal_sn) as conn:
            if not download:
                return {
                    "serialnumber": conn.get_serialnumber(),
                    "firmware_version": conn.get_firmware_version(),
                    "platform": conn.get_platform(),
                    "protocol": "legacy", "transport": "tcp" if conn.tcp else "udp",
                }
            # Read while the terminal remains enabled; no device/door changes.
            return [
                {"user_id": str(att.user_id), "timestamp": att.timestamp,
                 "punch": att.punch, "status": att.status}
                for att in conn.get_attendance()
            ]
    except EncryptedChallenge:
        if protocol != "auto" or transport == "udp":
            raise
        # Only negotiate once on the specific initial challenge, not after
        # timeout, wrong credentials, or any other connection error.
        return run_encrypted(ip, port, timeout, key, terminal_sn, download=download)


def pull_attendance(ip, port=4370, timeout=10, *, communication_key="0",
                    protocol="legacy", terminal_sn="", transport="auto"):
    records = _operate(ip, port, timeout, communication_key, protocol, terminal_sn, transport, True)
    for rec in records:
        rec["punch"] = None if rec["punch"] is None else PUNCH_MAP.get(rec["punch"], "AUTO")
    logger.info("Pulled %d records from %s", len(records), ip)
    return records


def test_connection(ip, port=4370, timeout=5, *, communication_key="0",
                    protocol="legacy", terminal_sn="", transport="auto"):
    try:
        info = _operate(ip, port, timeout, communication_key, protocol, terminal_sn, transport, False)
        return {"success": True, "message": "Connected successfully", "device_info": info}
    except Exception as exc:
        return {"success": False, "message": str(exc), "device_info": None}


def device_options(device):
    from app.services.device_secrets import unseal
    return {
        "timeout": device.connection_timeout,
        "communication_key": unseal(device.communication_key_encrypted),
        "protocol": device.communication_protocol,
        "terminal_sn": device.terminal_sn,
        "transport": device.transport,
    }
