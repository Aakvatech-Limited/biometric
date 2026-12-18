# ERPNext Biometric Sync — Flask App

A lightweight Flask web app that syncs ZKTeco/ESSL biometric attendance devices
into ERPNext Employee Checkin records.

## Requirements

- Python 3.9+
- Network access to ZKTeco devices (same LAN or VPN)
- ERPNext instance with API Key/Secret

## Quick Start (one click)

- **Linux:** double-click `setup_linux.sh` (or run `./setup_linux.sh`)
- **Windows:** double-click `setup_windows.bat`

Nothing needs to be installed first. The script:

1. Installs **Python 3.9+** and **Git** if they are missing
   - Windows: via `winget`, falling back to the official python.org / Git for
     Windows installers (per-user, silent)
   - Linux: via the system package manager (`apt`, `dnf`, `yum`, `zypper`,
     `pacman` or `apk`) — you'll be asked for your sudo password
2. Downloads the app (git clone) if the script was run on its own — into
   `~/biometric-sync` on Linux or `%LOCALAPPDATA%\BiometricSync` on Windows
   (override with the `BIOMETRIC_HOME` environment variable)
3. Creates the virtual environment, installs the Python packages, starts the
   app, and opens http://localhost:5050 in your browser

So the setup script alone is enough to install on a fresh machine. On Linux
you can also run:

```bash
curl -fsSL https://raw.githubusercontent.com/Aakvatech-Limited/biometric/main/setup_linux.sh | bash
```

Equivalent manual command once Python is installed:

```bash
python3 run.py    # Windows: python run.py
```

Optionally copy `.env.example` to `.env` to override defaults before first run.
To serve on a different port, set the `BIOMETRIC_PORT` environment variable
before launching.

## Setup Checklist

1. **Settings** → Enter your ERPNext URL, API Key, and API Secret → Save → Test Connection
2. **Devices** → Add each ZKTeco device (IP, port, direction)
3. **ERPNext** → On each Employee record, set `Attendance Device ID` to match the device user ID
4. **Settings** → Enable Auto Sync and set your sync interval

## Attendance Source: Direct vs BioTime

By default the app connects to each ZKTeco device directly (`pull_attendance` in
`app/services/zk_service.py`). If your site instead runs ZKTeco's own **BioTime**
middleware (which already owns the device connections via its ADMS/iClock push
protocol), switch the whole app over in **Settings → Attendance Source**:

- **Direct** — this app opens its own TCP/UDP session to each device's IP:port
  (the original behavior). Devices are configured with an IP address and port.
- **BioTime** — this app instead fetches already-captured punches from a BioTime
  server's REST API (`app/services/biotime_service.py`). Enter the BioTime URL,
  username, and password in Settings, then set each device's **Terminal Serial
  Number** (as registered in BioTime) instead of an IP/port.

This is a single switch for the whole install — one running instance is either
fully Direct or fully BioTime-backed, not a per-device mix. Whichever source is
active, the destination (Employee Checkin vs. Biometric Data Staging, below) is
unaffected — it's an independent setting.

Before pointing production sync at a BioTime server for the first time, run
`diagnose_biotime.py <url> <username> <password>` to confirm connectivity and
inspect the raw transaction data your BioTime version returns.

## How it Works

```
Scheduler (every N minutes)
    │
    ├── reads settings + devices from config.json
    └── loops over active devices
            │
            ├── connects via pyzk (ZKTeco TCP)
            ├── pulls attendance records
            ├── maps device user_id → Employee (attendance_device_id)
            ├── skips duplicates (asks ERPNext — checkin_exists)
            ├── creates Employee Checkin via ERPNext REST API
            └── records a sync log entry (in-memory + biometric_sync.log)
```

### No database needed

All configuration (ERPNext credentials, devices, shift types) lives in a
plain `config.json` next to the app — readable, editable, and easy to back
up. Synced attendance state lives in ERPNext itself: before pushing, the
app asks ERPNext whether a checkin already exists, so syncs can always be
safely re-run. The dashboard's sync history is in-memory and resets on
restart; the permanent record is `biometric_sync.log`.

> `config.json` contains your API credentials — keep it out of git
> (it is listed in `.gitignore`).
>
> **Upgrading from the script version:** on first start the app
> automatically migrates your settings and devices from the old
> `local_config.py` into `config.json` and keeps the old file as
> `local_config.py.bak`.

## Updates

When installed from a git clone, the app checks
[Aakvatech-Limited/biometric](https://github.com/Aakvatech-Limited/biometric)
(`main`) on startup and every 6 hours. If new commits exist, a popup lists
them with an **Update now** button, which fast-forwards the clone, reinstalls
dependencies when `requirements.txt` changed, and restarts the app. Settings
(`config.json`, `.env`) are untouched. **Later** hides the popup until a newer
commit lands; the sidebar badge and **Settings → App Updates** stay available.

The update is refused without changing files while a sync is running, when
tracked files have local edits, or when the clone has its own commits. Zip
installs do not expose automatic updates.

## Project Structure

```
biometric/
├── app/
│   ├── __init__.py              Flask app factory
│   ├── store.py                 config.json persistence + in-memory logs
│   ├── scheduler.py             APScheduler background job
│   ├── routes/
│   │   ├── dashboard.py         Main dashboard
│   │   ├── devices.py           Device CRUD
│   │   ├── settings.py          ERPNext settings
│   │   └── api.py               JSON API (sync triggers)
│   ├── services/
│   │   ├── zk_service.py        pyzk device communication
│   │   ├── erpnext_service.py   ERPNext REST API client
│   │   ├── sync_engine.py       Orchestration logic
│   │   └── updater.py           Git-based update checks + safe apply
│   └── templates/               Jinja2 HTML templates
├── config.py
├── run.py                       Auto-bootstrap launcher (venv + deps + start)
├── server.py                    Flask server entry point
├── service_manager.py           OS service install (systemd / Task Scheduler)
├── setup_linux.sh               One-click setup (Linux)
├── setup_windows.bat            One-click setup (Windows)
└── requirements.txt
```

## Running in Production (background service)

The app installs itself as an OS-level background service directly from the UI:

1. Launch the app with the setup script (see Quick Start).
2. Open **Settings** → **Background Service** → click **Install & Run in Background**.
3. The foreground window hands off to the background service within a few seconds.
   You can now close the terminal — the app keeps running and auto-starts on boot.

Under the hood:

- **Linux:** a systemd *user* service (`~/.config/systemd/user/biometric-erpnext-sync.service`,
  no sudo required) with `Restart=on-failure` and `loginctl enable-linger` so it also
  runs while you're logged out. Output is appended to `biometric_sync.log`.
- **Windows:** a Task Scheduler task (`ERPNextBiometricSyncService`) that starts at logon
  using `pythonw.exe` (no console window).

To disable auto-start, use **Settings → Background Service → Remove from Auto-Start**.

### Useful commands (Linux)

```bash
# Service status
systemctl --user status biometric-erpnext-sync

# Watch live logs
tail -f biometric_sync.log

# Restart / stop the service manually
systemctl --user restart biometric-erpnext-sync
systemctl --user stop biometric-erpnext-sync
```

## Direct standalone: encrypted ZKTeco readers (experimental)

Existing device records default to Legacy; no change to BioTime or ADMS is
required. New direct devices default to Auto. Direct mode supports mixed legacy
and encrypted devices. Auto starts a legacy connection, and switches to encrypted
TCP only if the initial connection response is exactly 6001. Other failures
(including rejected communication keys) stop the operation. Existing devices
can switch to Auto by explicitly entering their configured Comm Key.

### Backend setup and licensing gate

The MB360 ZMM501-NF28VF-Ver2.2.1 was separately tested with a read-only
diagnostic: 368 records of width 40, counts unchanged. The application adapter
uses the same reviewed experimental Python backend, installed **separately**
by an authorized administrator. No source from the backend is redistributed
with this app. Its author has not granted a redistribution license. Obtain
suitable authorization before using or distributing it for customer deployments;
do not treat public source visibility as a license.

With permission, obtain `reader_client.py` and `reader_crypto.py` from
https://github.com/mohnori/zkteco-native-reader/tree/700d6d383cacbe71c11280e5d0d46dcb6bb58cf7
and place them in a local directory outside the app or in the ignored
`native-reader/` directory. Use the exact Git blob versions at that revision.
If you already ran the MB360 compatibility diagnostic, these are the two
files in its `native-reader` directory. Set the app's `.env` variable
`BIOMETRIC_ENCRYPTED_READER_DIR` to that absolute directory (use forward slashes
in Windows paths) and restart the background service. The adapter checks both
source hashes and rejects missing/changed files. It never downloads code at
runtime. The normal dependency installation now includes cryptography 50.0.1
(Python 3.9.2+; use a currently supported Python version).

Configure the physical reader with standalone communication enabled, TCP 4370,
and the actual communication key. Do not change ADMS or firmware for this test.
Use the trusted device LAN/private VPN and restrict the Flask app to administrators
and trusted network clients (the existing app does not enforce authentication).
Do not expose port 4370 or the app management interface to the public internet.

1. Open Settings → Attendance Source → Direct.
2. Devices → Add/Edit Device. Set IP and port, choose Auto or Encrypted,
   enter the actual numeric Comm Key (explicitly enter 0 if configured),
   terminal serial number from the physical reader, and TCP/Auto transport.
3. Save, then Test connection. Expected result: Connected, matching serial,
   encrypted / tcp. A missing backend, wrong key or serial mismatch fails
   closed. No fallback to another authentication protocol follows a rejection.
4. Confirm ERPNext Employee mappings and import start date; run Sync Once
   on a test ERPNext site and compare Employee Checkin or Staging results.
5. Re-run once to verify deduplication in the chosen ERPNext path before
   enabling autosync. Confirm the device continues accepting punches.

The per-device Comm Key is stored as Fernet ciphertext. The separate master
key is generated locally in ignored `.device-secrets.key` with restrictive POSIX
permissions or provided via `BIOMETRIC_DEVICE_SECRET_KEY` from a service secret
store. Back up the master key separately from config.json; restrict Windows
directory/file ACLs to the service account and administrators. Never publish
either. An existing key is retained on blank edit; enter 0 explicitly to change
to zero. No key, ciphertext or derived session secrets are returned by the API.

The encrypted backend currently accepts only the validated 40-byte attendance
format, a 2 MB transfer bound and 55-second session deadline. It performs no
device-disable, unlock, clear or config commands. Its record output is captured
in memory (raw/JSON export disabled). A larger or changing log may require a
separate protocol improvement. Firmware/platform metadata on encrypted
connections is not asserted. The observed standalone encryption is not
certificate-validated TLS; the serial check is an operational identity check.

CLI connection-only test from the installed venv:

    python diagnose_device.py 192.168.1.9 4370 --protocol auto --serial YOUR_SERIAL

The diagnostic prompts for the configured key, never as an argument.
For K40 use its address with `--protocol legacy` and, if needed,
`--transport udp`. No attendance is modified by either path.

Development tests: `python -m unittest discover -s tests -v`.
Physical K40 regression and full application/ERPNext integration UAT remain
required; the earlier MB360 diagnostic is not proof of the new app flow.
