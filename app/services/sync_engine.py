"""
Sync engine: orchestrates ZK pull → ERPNext push for one or all devices.

No local record of synced data is kept — ERPNext is the source of truth
(``checkin_exists`` prevents duplicates), so a sync can always be re-run
safely.  Run history is recorded via the in-memory log in ``app.store``.
"""
import logging
import threading

import requests

from app import store
from app.services.zk_service import pull_attendance
from app.services.biotime_service import pull_transactions
from app.services import adms_service
from app.services.erpnext_service import ERPNextClient

logger = logging.getLogger(__name__)

_in_progress_lock = threading.Lock()
_in_progress: dict[int, dict] = {}


def get_in_progress() -> dict:
    """Return a snapshot of devices currently syncing."""
    with _in_progress_lock:
        return {device_id: state["name"] for device_id, state in _in_progress.items()}


def sync_device(device: store.Device) -> store.LogEntry:
    """
    Run a full sync cycle for a single device.
    Returns the LogEntry created.
    """
    with _in_progress_lock:
        state = _in_progress.setdefault(device.id, {"name": device.name, "count": 0})
        state["count"] += 1
    try:
        return _sync_device(device)
    finally:
        with _in_progress_lock:
            state = _in_progress.get(device.id)
            if state:
                state["count"] -= 1
                if state["count"] <= 0:
                    _in_progress.pop(device.id, None)


def _sync_device(device: store.Device) -> store.LogEntry:
    settings = store.get_settings()

    # Validate settings
    if not settings.erpnext_url or not settings.api_key or not settings.api_secret:
        return store.add_log(
            device.id,
            status="Failed",
            message="ERPNext credentials not configured. Go to Settings and save your API credentials.",
        )

    if settings.attendance_source == "biotime":
        if not settings.biotime_url or not settings.biotime_username or not settings.biotime_password:
            return store.add_log(
                device.id,
                status="Failed",
                message="BioTime credentials not configured. Go to Settings and save your BioTime URL/username/password.",
            )
        if not device.terminal_sn:
            return store.add_log(
                device.id,
                status="Failed",
                message="This device has no Terminal Serial Number set — required in BioTime mode.",
            )

    if settings.attendance_source == "adms" and not device.terminal_sn:
        return store.add_log(
            device.id,
            status="Failed",
            message="This device has no Terminal Serial Number set — required in Push (ADMS) mode.",
        )

    pulled = 0
    pushed = 0
    skipped = 0
    failed = 0   # records ERPNext rejected (validation errors)
    errors = []
    queued = 0   # ADMS punches consumed from the queue (acked only on success)

    try:
        # 1. Pull attendance records — from BioTime, the ADMS push queue,
        #    or directly from the device
        if settings.attendance_source == "biotime":
            records = pull_transactions(
                settings.biotime_url, settings.biotime_username, settings.biotime_password,
                terminal_sn=device.terminal_sn, since=device.last_synced_at,
            )
        elif settings.attendance_source == "adms":
            records = adms_service.pending_records(device.terminal_sn)
            queued = len(records)
        else:
            records = pull_attendance(device.ip_address, port=device.port)
        pulled = len(records)

        if pulled == 0:
            store.touch_device_sync(device.id)
            return store.add_log(
                device.id,
                status="No Data",
                records_pulled=0,
                message=_no_data_message(settings.attendance_source, device),
            )

        # Filter by import_start_date if set
        if settings.import_start_date:
            records = [r for r in records if r["timestamp"].date() >= settings.import_start_date]
            pulled = len(records)

        client = ERPNextClient(settings.erpnext_url, settings.api_key, settings.api_secret)

        if settings.enable_staging:
            # 2a. Staging enabled: send raw records to Biometric Data Staging
            #     ONLY. Do not also create Employee Checkins here — the
            #     staging table's hourly job creates them, so doing both
            #     would double-punch every record.
            if records:
                client.push_to_staging(
                    records,
                    device_id=str(device.device_id),
                    latitude=device.latitude,
                    longitude=device.longitude,
                )
                pushed = len(records)
                logger.info(f"Pushed {pushed} records to Biometric Data Staging")

            status = "Success"
            message = f"Pulled {pulled}, sent {pushed} to Biometric Data Staging."

        else:
            # 2b. Staging disabled: push Employee Checkins directly, as before.
            employee_map = client.get_employees_by_device_id()
            logger.info(
                "Employee map has %d entries; sample keys: %s",
                len(employee_map),
                sorted(employee_map.keys())[:10],
            )

            # Log a sample of incoming user_ids so mismatches are visible
            sample_uids = list({r["user_id"] for r in records[:50]})
            logger.info("Sample user_ids from device: %s", sorted(sample_uids)[:10])

            no_map_uids: set = set()
            for rec in records:
                uid = rec["user_id"]
                employee = employee_map.get(uid)

                if not employee:
                    no_map_uids.add(uid)
                    skipped += 1
                    continue

                ts = rec["timestamp"].strftime("%Y-%m-%d %H:%M:%S")
                log_type = _resolve_log_type(rec["punch"], device.punch_direction)

                if client.checkin_exists(employee, ts):
                    skipped += 1
                    continue

                # One rejected punch must not block every later one
                try:
                    client.create_checkin(
                        employee=employee,
                        timestamp=ts,
                        log_type=log_type,
                        device_id=str(device.device_id),
                        latitude=device.latitude,
                        longitude=device.longitude,
                    )
                except requests.HTTPError as e:
                    if e.response is None or e.response.status_code in (401, 403) \
                            or e.response.status_code >= 500:
                        raise  # credentials / server down: every record would fail
                    failed += 1
                    logger.warning(f"Checkin rejected for {employee} (device user {uid}) at {ts}: {e}")
                    if len(errors) < 3:
                        errors.append(f"{employee} @ {ts}: {e}")
                    continue
                pushed += 1

            if no_map_uids:
                logger.warning(
                    "No ERPNext mapping for device user IDs: %s",
                    sorted(no_map_uids)[:20],
                )
            message = f"Pulled {pulled}, pushed {pushed}, skipped {skipped} (no mapping or duplicate)."
            if failed:
                # Not "Success": keeps ADMS punches queued so rejected ones are retried
                status = "Failed"
                message += f" {failed} rejected by ERPNext — " + "; ".join(errors)
                if failed > len(errors):
                    message += f" (+{failed - len(errors)} more, see biometric_sync.log)"
            else:
                status = "Success"

            # Update last_sync_of_checkin on all linked shift types
            if pushed > 0:
                from datetime import datetime
                sync_ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
                for shift_type in device.shift_types:
                    client.update_shift_type_last_sync(shift_type, sync_ts)

    except Exception as e:
        logger.exception(f"Sync failed for device {device.name}")
        status = "Failed"
        message = str(e)

    if status == "Success" and queued:
        adms_service.ack(device.terminal_sn, queued)

    store.touch_device_sync(device.id)
    return store.add_log(
        device.id,
        status=status,
        records_pulled=pulled,
        records_pushed=pushed,
        records_skipped=skipped,
        message=message,
    )


def sync_all_devices():
    """Sync all active devices. Called by the scheduler."""
    devices = store.get_devices(active_only=True)
    logger.info(f"Auto sync: found {len(devices)} active device(s)")
    results = []
    for device in devices:
        result = sync_device(device)
        results.append(result)
    return results


def _no_data_message(source: str, device: store.Device) -> str:
    if source != "adms":
        return "Device connected but returned no attendance records."
    seen = adms_service.last_seen(device.terminal_sn)
    if seen is None:
        return ("No punches received. The device has not contacted the app since it "
                "started — check its Cloud Server Setting points to this PC.")
    return f"No new punches received. Device last contacted the app at {seen:%H:%M:%S}."


def _resolve_log_type(punch: str, device_direction: str) -> str:
    """Determine the Employee Checkin log_type."""
    if device_direction in ("IN", "OUT"):
        return device_direction
    # AUTO: trust the punch value from the device
    if punch in ("IN", "OUT"):
        return punch
    return "IN"  # fallback
