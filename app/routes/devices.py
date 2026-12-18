from flask import Blueprint, render_template, request, redirect, url_for, flash, abort
from app import store

devices_bp = Blueprint("devices", __name__)


def _parse_shift_types(raw: str):
    return [s.strip() for s in raw.split(",") if s.strip()]


def _parse_optional_coordinate(raw: str, label: str, minimum: float, maximum: float):
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{label} must be a number.")
    if not minimum <= value <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}.")
    return value


def _direct_fields(form, source, device=None):
    if source != "direct":
        return {}
    from app.services.device_secrets import seal, unseal
    from app.services.zk_service import validate_options

    protocol = form.get("communication_protocol", device.communication_protocol if device else "auto")
    transport = form.get("transport", device.transport if device else "auto")
    try:
        timeout = int(form.get("connection_timeout", device.connection_timeout if device else 10))
    except ValueError:
        raise ValueError("Connection timeout must be an integer.") from None
    supplied = form.get("communication_key", "")
    existing = device.communication_key_encrypted if device else ""
    key = supplied or (unseal(existing) if existing else "0")
    serial = form.get("terminal_sn", "").strip()
    if protocol in ("auto", "encrypted") and not (supplied or existing):
        raise ValueError("Enter the configured communication key (0 only if configured).")
    validate_options(protocol, transport, timeout, serial, key)
    fields = {"communication_protocol": protocol, "transport": transport, "connection_timeout": timeout}
    if supplied:
        fields["communication_key_encrypted"] = seal(supplied)
    return fields


def _get_device_or_404(device_id: int):
    device = store.get_device(device_id)
    if device is None:
        abort(404)
    return device


@devices_bp.route("/")
def index():
    from app.services.adms_service import unknown_devices
    return render_template("devices.html", devices=store.get_devices(),
                           attendance_source=store.get_settings().attendance_source,
                           unknown_devices=unknown_devices())


@devices_bp.route("/new", methods=["GET", "POST"])
def new():
    if request.method == "POST":
        try:
            latitude = _parse_optional_coordinate(request.form.get("latitude"), "Latitude", -90, 90)
            longitude = _parse_optional_coordinate(request.form.get("longitude"), "Longitude", -180, 180)
            direct_fields = _direct_fields(request.form, store.get_settings().attendance_source)
        except ValueError as exc:
            flash(str(exc), "danger")
            return render_template("device_form.html", device=None, selected_shift_types=_parse_shift_types(request.form.get("shift_types", "")),
                                   attendance_source=store.get_settings().attendance_source)
        device = store.add_device(
            name=request.form["name"],
            device_id=int(request.form.get("device_id", 1)),
            ip_address=request.form.get("ip_address", ""),
            port=int(request.form.get("port", 4370)),
            terminal_sn=request.form.get("terminal_sn", "").strip(),
            punch_direction=request.form.get("punch_direction", "AUTO"),
            is_active=bool(request.form.get("is_active")),
            shift_types=_parse_shift_types(request.form.get("shift_types", "")),
            latitude=latitude,
            longitude=longitude,
            **direct_fields,
        )
        flash(f'Device "{device.name}" added.', "success")
        return redirect(url_for("devices.index"))
    return render_template("device_form.html", device=None, selected_shift_types=[],
                           attendance_source=store.get_settings().attendance_source)


@devices_bp.route("/<int:device_id>/edit", methods=["GET", "POST"])
def edit(device_id):
    device = _get_device_or_404(device_id)
    if request.method == "POST":
        try:
            latitude = _parse_optional_coordinate(request.form.get("latitude"), "Latitude", -90, 90)
            longitude = _parse_optional_coordinate(request.form.get("longitude"), "Longitude", -180, 180)
            direct_fields = _direct_fields(request.form, store.get_settings().attendance_source, device)
        except ValueError as exc:
            flash(str(exc), "danger")
            return render_template("device_form.html", device=device,
                                   selected_shift_types=_parse_shift_types(request.form.get("shift_types", "")),
                                   attendance_source=store.get_settings().attendance_source)
        device = store.update_device(
            device_id,
            name=request.form["name"],
            device_id=int(request.form.get("device_id", 1)),
            ip_address=request.form.get("ip_address", ""),
            port=int(request.form.get("port", 4370)),
            terminal_sn=request.form.get("terminal_sn", "").strip(),
            punch_direction=request.form.get("punch_direction", "AUTO"),
            is_active=bool(request.form.get("is_active")),
            shift_types=_parse_shift_types(request.form.get("shift_types", "")),
            latitude=latitude,
            longitude=longitude,
            **direct_fields,
        )
        flash(f'Device "{device.name}" updated.', "success")
        return redirect(url_for("devices.index"))
    return render_template("device_form.html", device=device,
                           selected_shift_types=device.shift_types,
                           attendance_source=store.get_settings().attendance_source)


@devices_bp.route("/<int:device_id>/delete", methods=["POST"])
def delete(device_id):
    device = _get_device_or_404(device_id)
    store.delete_device(device_id)
    flash(f'Device "{device.name}" deleted.', "info")
    return redirect(url_for("devices.index"))


@devices_bp.route("/<int:device_id>/logs")
def logs(device_id):
    device = _get_device_or_404(device_id)
    device_logs = store.get_logs(device_id=device_id, limit=50)
    return render_template("device_logs.html", device=device, logs=device_logs)
