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
"""
import uuid

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from accounts.api_permissions import HasSetupOrFullAccess
from accounts.device_services import (
    DeviceActorNotAllowed,
    DeviceIdTaken,
    InvalidDeviceDetails,
    register_device,
)
from accounts.pairing import PairingNotAllowed, issue_pairing_code

BAD_REQUEST = "Send device_id, name and platform as text."
CANNOT_PAIR = "This device cannot be paired by you."


def _error(message, http_status):
    return Response({"detail": message}, status=http_status)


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