"""Device endpoints (pieces 2e-1 onward).

Like the login views, these are front desks: they check the shape of the
request, call a service from device_services.py (or the other device
services), and turn the answer into an HTTP reply. The business rules stay in
the services. The person comes from the token (request.user), never from the
request body.

POST /api/devices/register/ (piece 2e-1)
  Setup or full access. Registers a pending device for the caller's shop.
  201  new device registered.
  200  the same device id was registered by this shop before (a safe retry).
       Nothing new is written.
  400  missing or wrong fields, bad device id, bad name or platform.
  401  no valid token (from the authentication, before this code runs).
  403  this person or shop may not register a device.
  409  the device id cannot be used (it belongs to another shop). The reply
       never says which shop.

POST /api/devices/<device_id>/pairing-code/ (piece 2e-2)
  Setup or full access. A pending device asks for its 6-digit pairing code, to
  show on its own screen. The code is shown once and only a fingerprint of it
  is stored. Asking again replaces the code.
  200  the code and when it stops working.
  400  the device id in the address is not a UUID.
  401  no valid token.
  403  one answer for every reason: the device is not registered by this
       person, is not pending, is not in this shop, or the request does not
       come from that same device. The reply never says which.

POST /api/devices/<device_id>/approve/ (piece 2e-3)
  Full access only. The owner approves a pending device with the pairing code
  shown on it AND their own password. The person and the approving phone come
  from the verified token, never from the body.
  200  the device, now authorized.
  400  bad device id, or the code or password is missing or not text.
  401  no valid token. 403 also covers a setup-access phone.
  403  not allowed ("This request is not allowed."), a wrong pairing code, or a
       wrong password. 403 and not 401, so the app does not think the login
       ran out.
  404  not a pending device of this shop (one answer, also for another shop's).
  429  too many wrong passwords. Retry-After says how long to wait.

POST /api/devices/<device_id>/reject/ (piece 2e-3)
  Full access only. The owner rejects a pending device, with a written reason.
  200  the device, now deactivated.
  400  bad device id, or the reason is missing, not text, empty or too long.
  401, 403, 404  as for approve.

POST /api/devices/<device_id>/deactivate/ (piece 2e-4)
  Full access only. The owner switches off an authorized device with their own
  password. The reason is optional. The approving phone comes from the verified
  token, never from the body.
  200  the device, now deactivated. Its old tokens stop working at once.
  400  bad device id, password missing or not text, reason not text or too long.
  401  no valid token. 403 also covers a setup-access phone, a manager without
       the permission, and a wrong password.
  404  not an authorized device of this shop (one answer, also for another
       shop's).
  409  this is the shop's last authorized device, so it must stay on.
  429  too many wrong passwords. Retry-After says how long to wait.

POST /api/devices/<device_id>/reactivate/ (piece 2e-4)
  Full access only. The owner switches a deactivated device back on, with their
  own password AND a written reason. A rejected device was never authorized, so
  it can never be reactivated.
  200  the device, now authorized.
  400, 401, 403, 404, 429  as for deactivate (the reason is required here).
  
  
GET /api/devices/ (piece 2e-5)
  Full access only, and only the owner (devices.manage). Lists every device of
  the caller's shop, newest first. Pairing-code fields are never shown.
  200  {"devices": [...]}
  401  no valid token. 403  not the owner, or a setup-access phone.

GET /api/devices/<device_id>/ (piece 2e-5)
  Setup or full access. A phone may always look at ITSELF (this is how a new
  phone finds out whether it has been approved). The owner on a full-access
  phone may look at any device of the shop.
  200  {"device": {...}}
  400  the device id in the address is not a UUID.
  401  no valid token.
  404  one answer for every other case: no such device, another shop's device,
       or a device this caller may not look at. The reply never says which.
"""


import math
import uuid

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from accounts.access import has_permission
from accounts.api_permissions import HasFullAccess, HasSetupOrFullAccess
from accounts.login_service import ACCESS_FULL
from accounts.device_approval import (
    ApprovalLocked,
    ApprovalNotAllowed,
    InvalidApprovalTarget,
    InvalidReason,
    WrongPairingCode,
    WrongPassword,
    approve_device,
    reject_device,
)
from accounts.device_lifecycle import (
    LastAuthorizedDevice,
    deactivate_device,
    reactivate_device,
)
from accounts.device_services import (
    DeviceActorNotAllowed,
    DeviceIdTaken,
    InvalidDeviceDetails,
    register_device,
)
from accounts.models import Device
from accounts.pairing import PairingNotAllowed, issue_pairing_code

BAD_REQUEST = "Send device_id, name and platform as text."
CANNOT_PAIR = "This device cannot be paired by you."
APPROVE_BAD_REQUEST = "Send pairing_code and password as text."
REJECT_BAD_REQUEST = "Send reason as text."
PASSWORD_BAD_REQUEST = "Send password as text."
REACTIVATE_BAD_REQUEST = "Send password and reason as text."
NOT_ALLOWED = "This request is not allowed."
NO_SUCH_DEVICE = "This device cannot be found."


def _error(message, http_status, headers=None):
    return Response({"detail": message}, status=http_status, headers=headers)


def _device_body(device):
    return {
        "device": {
            "id": device.id,
            "name": device.name,
            "platform": device.platform,
            "status": device.status,
        }
    }


@api_view(["POST"])
@permission_classes([HasSetupOrFullAccess])
def register_device_view(request):
    data = request.data
    if not isinstance(data, dict):
        return _error(BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    device_id_text = data.get("device_id")
    name = data.get("name")
    platform = data.get("platform")
    if not all(isinstance(v, str) for v in (device_id_text, name, platform)):
        return _error(BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    try:
        device_id = uuid.UUID(device_id_text)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    try:
        device, created = register_device(
            actor=request.user, device_id=device_id, name=name, platform=platform
        )
    except InvalidDeviceDetails as error:
        return _error(str(error), status.HTTP_400_BAD_REQUEST)
    except DeviceActorNotAllowed as error:
        return _error(str(error), status.HTTP_403_FORBIDDEN)
    except DeviceIdTaken as error:
        return _error(str(error), status.HTTP_409_CONFLICT)

    http_status = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return Response(_device_body(device), status=http_status)


@api_view(["POST"])
@permission_classes([HasSetupOrFullAccess])
def pairing_code_view(request, device_id):
    try:
        target_id = uuid.UUID(device_id)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    # The code must appear on the new phone itself, so the request has to come
    # from the device named in the address. The calling device comes from the
    # verified token, never from anything the app sends.
    calling_device = request.auth.device
    if calling_device is None or calling_device.id != target_id:
        return _error(CANNOT_PAIR, status.HTTP_403_FORBIDDEN)

    try:
        code, expires_at = issue_pairing_code(
            actor=request.user, device_id=target_id
        )
    except (PairingNotAllowed, DeviceActorNotAllowed):
        return _error(CANNOT_PAIR, status.HTTP_403_FORBIDDEN)

    return Response(
        {"pairing_code": code, "expires_at": expires_at},
        status=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store"},
    )


def _is_text(*values):
    return all(isinstance(value, str) for value in values)


@api_view(["POST"])
@permission_classes([HasFullAccess])
def approve_device_view(request, device_id):
    try:
        target_id = uuid.UUID(device_id)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    data = request.data
    if not isinstance(data, dict):
        return _error(APPROVE_BAD_REQUEST, status.HTTP_400_BAD_REQUEST)
    pairing_code = data.get("pairing_code")
    password = data.get("password")
    if not _is_text(pairing_code, password) or not pairing_code or not password:
        return _error(APPROVE_BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    # The person and the approving phone come from the verified token.
    try:
        device = approve_device(
            actor=request.user,
            approving_device=request.auth.device,
            device_id=target_id,
            pairing_code=pairing_code,
            password=password,
        )
    except ApprovalLocked as error:
        wait = (error.locked_until - timezone.now()).total_seconds()
        seconds = max(1, math.ceil(wait))
        return _error(
            str(error),
            status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(seconds)},
        )
    except (ApprovalNotAllowed, WrongPairingCode, WrongPassword) as error:
        return _error(str(error), status.HTTP_403_FORBIDDEN)
    except InvalidApprovalTarget as error:
        return _error(str(error), status.HTTP_404_NOT_FOUND)

    return Response(_device_body(device), status=status.HTTP_200_OK)


@api_view(["POST"])
@permission_classes([HasFullAccess])
def reject_device_view(request, device_id):
    try:
        target_id = uuid.UUID(device_id)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    data = request.data
    if not isinstance(data, dict) or not _is_text(data.get("reason")):
        return _error(REJECT_BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    try:
        device = reject_device(
            actor=request.user,
            approving_device=request.auth.device,
            device_id=target_id,
            reason=data["reason"],
        )
    except InvalidReason as error:
        return _error(str(error), status.HTTP_400_BAD_REQUEST)
    except ApprovalNotAllowed as error:
        return _error(str(error), status.HTTP_403_FORBIDDEN)
    except InvalidApprovalTarget as error:
        return _error(str(error), status.HTTP_404_NOT_FOUND)

    return Response(_device_body(device), status=status.HTTP_200_OK)


def _lifecycle_error(error):
    """Turn a refusal from the device lifecycle service into an HTTP reply."""
    if isinstance(error, ApprovalLocked):
        wait = (error.locked_until - timezone.now()).total_seconds()
        seconds = max(1, math.ceil(wait))
        return _error(
            str(error),
            status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(seconds)},
        )
    if isinstance(error, InvalidReason):
        return _error(str(error), status.HTTP_400_BAD_REQUEST)
    if isinstance(error, InvalidApprovalTarget):
        return _error(str(error), status.HTTP_404_NOT_FOUND)
    if isinstance(error, LastAuthorizedDevice):
        return _error(str(error), status.HTTP_409_CONFLICT)
    # ApprovalNotAllowed and WrongPassword: 403, not 401, so the app does not
    # think the login ran out.
    return _error(str(error), status.HTTP_403_FORBIDDEN)


@api_view(["POST"])
@permission_classes([HasFullAccess])
def deactivate_device_view(request, device_id):
    try:
        target_id = uuid.UUID(device_id)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    data = request.data
    if (
        not isinstance(data, dict)
        or not _is_text(data.get("password"))
        or not data["password"]
    ):
        return _error(PASSWORD_BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    # The person and the approving phone come from the verified token.
    try:
        device = deactivate_device(
            actor=request.user,
            approving_device=request.auth.device,
            device_id=target_id,
            password=data["password"],
            reason=data.get("reason"),
        )
    except (
        ApprovalLocked, ApprovalNotAllowed, WrongPassword, InvalidApprovalTarget,
        InvalidReason, LastAuthorizedDevice,
    ) as error:
        return _lifecycle_error(error)

    return Response(_device_body(device), status=status.HTTP_200_OK)


@api_view(["POST"])
@permission_classes([HasFullAccess])
def reactivate_device_view(request, device_id):
    try:
        target_id = uuid.UUID(device_id)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    data = request.data
    if (
        not isinstance(data, dict)
        or not _is_text(data.get("password"), data.get("reason"))
        or not data["password"]
    ):
        return _error(REACTIVATE_BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    try:
        device = reactivate_device(
            actor=request.user,
            approving_device=request.auth.device,
            device_id=target_id,
            password=data["password"],
            reason=data["reason"],
        )
    except (
        ApprovalLocked, ApprovalNotAllowed, WrongPassword, InvalidApprovalTarget,
        InvalidReason,
    ) as error:
        return _lifecycle_error(error)

    return Response(_device_body(device), status=status.HTTP_200_OK)

def _device_detail(device):
    """What the app may know about a device. No pairing-code fields, ever."""
    return {
        "id": device.id,
        "name": device.name,
        "platform": device.platform,
        "status": device.status,
        "authorized_via": device.authorized_via,
        "authorized_at": device.authorized_at,
        "deactivated_at": device.deactivated_at,
        "created_at": device.created_at,
    }


@api_view(["GET"])
@permission_classes([HasFullAccess])
def device_list_view(request):
    if not has_permission(request.user, "devices.manage"):
        return _error(NOT_ALLOWED, status.HTTP_403_FORBIDDEN)

    devices = Device.objects.filter(
        business_id=request.user.business_id
    ).order_by("-created_at", "-id")
    return Response({"devices": [_device_detail(d) for d in devices]})


@api_view(["GET"])
@permission_classes([HasSetupOrFullAccess])
def device_detail_view(request, device_id):
    try:
        target_id = uuid.UUID(device_id)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    # A phone may always look at itself. The calling device comes from the
    # verified token, never from anything the app sends.
    calling_device = request.auth.device
    looking_at_itself = calling_device is not None and calling_device.id == target_id

    owner_on_full_access = (
        request.auth.access == ACCESS_FULL
        and has_permission(request.user, "devices.manage")
    )
    if not (looking_at_itself or owner_on_full_access):
        return _error(NO_SUCH_DEVICE, status.HTTP_404_NOT_FOUND)

    device = Device.objects.filter(
        pk=target_id, business_id=request.user.business_id
    ).first()
    if device is None:
        return _error(NO_SUCH_DEVICE, status.HTTP_404_NOT_FOUND)

    return Response({"device": _device_detail(device)})