#!/usr/bin/env python3
"""
Biometric Sync — Auto-bootstrapping launcher.

This script handles the full setup automatically:
  1. Creates a Python virtual environment (if not present)
  2. Installs required dependencies (if not already installed)
  3. Launches the Flask application

Non-technical users only need to run:
    python run.py          (or python3 run.py on Linux)

No manual venv activation or pip commands needed.
"""

import hashlib
import os
import platform
import socket
import subprocess
import sys
import urllib.request
import webbrowser

# --------------------------------------------------------------------------- #
#  Paths
# --------------------------------------------------------------------------- #
APP_DIR = os.path.dirname(os.path.abspath(__file__))
VENV_DIR = os.path.join(APP_DIR, "venv")
REQUIREMENTS = os.path.join(APP_DIR, "requirements.txt")
SERVER_MODULE = os.path.join(APP_DIR, "server.py")

IS_WINDOWS = platform.system() == "Windows"
PYTHON_BIN = os.path.join(
    VENV_DIR, "Scripts" if IS_WINDOWS else "bin", "python.exe" if IS_WINDOWS else "python"
)
PIP_BIN = os.path.join(
    VENV_DIR, "Scripts" if IS_WINDOWS else "bin", "pip.exe" if IS_WINDOWS else "pip"
)

PORT = int(os.environ.get("BIOMETRIC_PORT", 5050))
DASHBOARD_URL = f"http://localhost:{PORT}"

# Encrypted reader backend — pinned commit, verified by git blob SHA-1
_READER_COMMIT = "700d6d383cacbe71c11280e5d0d46dcb6bb58cf7"
_READER_FILES = {
    "reader_crypto.py": "16f9b6abc1324517bcc35e8aae04cedeb95255e3",
    "reader_client.py": "d5a0b5c6f1f0a57b38360e1da4e735c716d6f274",
}
_READER_DIR = os.path.join(APP_DIR, "native-reader")
_RAW_BASE = f"https://raw.githubusercontent.com/mohnori/zkteco-native-reader/{_READER_COMMIT}"
_ENV_FILE = os.path.join(APP_DIR, ".env")
_ENV_KEY = "BIOMETRIC_ENCRYPTED_READER_DIR"


def _blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def _file_ok(path: str, expected: str) -> bool:
    try:
        return _blob_sha1(open(path, "rb").read()) == expected
    except OSError:
        return False


def _set_env_var(key: str, value: str) -> None:
    """Add or update a line in .env without touching other lines."""
    lines = []
    found = False
    if os.path.exists(_ENV_FILE):
        with open(_ENV_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
    for i, line in enumerate(lines):
        if line.startswith(f"{key}=") or line.startswith(f"# {key}="):
            lines[i] = f"{key}={value}\n"
            found = True
            break
    if not found:
        lines.append(f"{key}={value}\n")
    with open(_ENV_FILE, "w", encoding="utf-8") as f:
        f.writelines(lines)


def setup_encrypted_reader() -> None:
    """Download the pinned encrypted reader backend if missing or hash-mismatched."""
    all_ok = all(
        _file_ok(os.path.join(_READER_DIR, name), expected)
        for name, expected in _READER_FILES.items()
    )
    if all_ok and os.environ.get(_ENV_KEY) == _READER_DIR:
        print("[✓] Encrypted reader backend already set up.")
        return

    if not all_ok:
        print("[…] Downloading encrypted reader backend (pinned commit)...")
        os.makedirs(_READER_DIR, exist_ok=True)
        for name, expected in _READER_FILES.items():
            dest = os.path.join(_READER_DIR, name)
            url = f"{_RAW_BASE}/{name}"
            with urllib.request.urlopen(url) as resp:  # noqa: S310
                data = resp.read()
            digest = _blob_sha1(data)
            if digest != expected:
                raise RuntimeError(
                    f"Integrity check failed for {name} (got {digest}, expected {expected}). "
                    "The downloaded file does not match the pinned commit."
                )
            with open(dest, "wb") as f:
                f.write(data)
        print("[✓] Encrypted reader backend downloaded and verified.")

    # Ensure .env points to the reader dir and the current process sees it.
    _set_env_var(_ENV_KEY, _READER_DIR)
    os.environ[_ENV_KEY] = _READER_DIR
    print(f"[✓] {_ENV_KEY} set to {_READER_DIR}")


def print_banner() -> None:
    """Display a startup banner."""
    print()
    print("=" * 52)
    print("   Biometric Sync — Auto Setup & Launch")
    print("=" * 52)
    print()


def is_port_in_use(port: int = PORT) -> bool:
    """Check if the service is already running on the given port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def create_venv() -> None:
    """Create the virtual environment if it doesn't exist."""
    if os.path.isfile(PYTHON_BIN) and os.path.isfile(PIP_BIN):
        print("[✓] Virtual environment found.")
        return

    # A venv without pip is left behind when it was created before the
    # system's venv/ensurepip support was installed — rebuild it.
    print("[…] Creating virtual environment...")
    subprocess.check_call(
        [sys.executable, "-m", "venv", "--clear", VENV_DIR],
        cwd=APP_DIR,
    )
    print("[✓] Virtual environment created.")


def install_dependencies() -> None:
    """Install/upgrade dependencies from requirements.txt."""
    # Check if the key packages are importable from the venv to skip
    # unnecessary installs (pyzk imports as `zk`)
    check = subprocess.run(
        [
            PYTHON_BIN, "-c",
            "import flask, apscheduler, zk, requests, dotenv, cryptography",
        ],
        capture_output=True,
    )
    if check.returncode == 0:
        print("[✓] Dependencies already installed.")
        return

    print("[…] Installing dependencies (this may take a minute)...")
    subprocess.check_call(
        [PIP_BIN, "install", "--quiet", "--disable-pip-version-check", "-r", REQUIREMENTS],
        cwd=APP_DIR,
    )
    print("[✓] Dependencies installed.")


def launch_app() -> None:
    """Launch the Flask application using the venv Python."""
    # Check if the service is already running as a background service
    if is_port_in_use():
        print()
        print("[✓] Service is already running in the background!")
        print(f"    Dashboard: {DASHBOARD_URL}")
        print()
        print("    Opening your browser...")
        try:
            webbrowser.open(DASHBOARD_URL)
        except Exception:
            pass
        print()
        print("    Use the dashboard to manage the service.")
        print("    This terminal window can be closed.")
        return

    print()
    print("─" * 52)
    print("  Starting Biometric Sync...")
    print(f"  Dashboard: {DASHBOARD_URL}")
    print("─" * 52)
    print()
    print("  ℹ  Once you click 'Install & Run in Background' in")
    print("     Settings, the service will run on boot and you")
    print("     can close this terminal window.")
    print()

    # Start Flask as a subprocess so the browser-opener can fire
    try:
        proc = subprocess.Popen([PYTHON_BIN, SERVER_MODULE], cwd=APP_DIR)

        # Wait for Flask to be ready, then open browser
        import time
        for _ in range(20):  # wait up to 4 seconds
            time.sleep(0.2)
            if is_port_in_use():
                break

        try:
            webbrowser.open(DASHBOARD_URL)
        except Exception:
            pass

        # Keep running until the user presses Ctrl+C
        proc.wait()
        sys.exit(proc.returncode)
    except KeyboardInterrupt:
        print("\nService stopped.")
        proc.terminate()
        sys.exit(0)


def main() -> None:
    print_banner()

    try:
        create_venv()
        install_dependencies()
        setup_encrypted_reader()
        launch_app()
    except (subprocess.CalledProcessError, FileNotFoundError, OSError) as exc:
        print(f"\n[✗] Setup failed: {exc}")
        print("    Please ensure Python 3.9+ is installed and try again.")
        if IS_WINDOWS:
            input("\nPress Enter to exit...")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nAborted.")
        sys.exit(0)


if __name__ == "__main__":
    main()
