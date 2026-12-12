"""The login endpoint: POST /api/auth/login/ (piece 2d-2).

This view is the front desk. It checks the shape of the request, then hands
the work to login() in login_service.py and turns the answer into an HTTP
reply. It holds no password, device or token rules of its own.

Login is the one place that is open to a person with no token, so this view
turns off the project's default authentication and permission rules.

Replies (approved table):
  200  logged in. The raw token is in this reply only, and is never shown again.
  400  the request is bad: missing or wrong fields, bad device id, unusable phone
       number. No password was checked, so this is not a wrong try.
  401  wrong phone number or password (also inactive person or shop).
  403  password is right, but this device is not allowed.
  429  too many wrong tries. Retry-After says how many seconds to wait.
Error replies are one short safe message. They never hold a password, a token
or any internal detail.
"""
import math
import uuid

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import (
    api_view,
    authentication_classes,
    permission_classes,
)
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from accounts.api_permissions import HasSetupOrFullAccess
from accounts.login_service import (
    InvalidLoginDevice,
    LoginDeviceNotAllowed,
    LoginLocked,
    LoginRefused,
    login,
    logout,
)
from core.phone import InvalidPhoneNumber

BAD_REQUEST = "Send country, phone, password and device_id as text."


def _error(message, http_status, headers=None):
    return Response({"detail": message}, status=http_status, headers=headers)


@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
def login_view(request):
    data = request.data
    if not isinstance(data, dict):
        return _error(BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    country = data.get("country")
    phone = data.get("phone")
    password = data.get("password")
    device_id_text = data.get("device_id")
    fields = (country, phone, password, device_id_text)
    if not all(isinstance(field, str) and field for field in fields):
        return _error(BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    try:
        device_id = uuid.UUID(device_id_text)
    except ValueError:
        return _error("The device id must be a UUID.", status.HTTP_400_BAD_REQUEST)

    try:
        result = login(country, phone, password, device_id)
    except (InvalidPhoneNumber, InvalidLoginDevice) as error:
        return _error(str(error), status.HTTP_400_BAD_REQUEST)
    except LoginRefused as error:
        return _error(str(error), status.HTTP_401_UNAUTHORIZED)
    except LoginDeviceNotAllowed as error:
        return _error(str(error), status.HTTP_403_FORBIDDEN)
    except LoginLocked as error:
        wait = (error.locked_until - timezone.now()).total_seconds()
        seconds = max(1, math.ceil(wait))
        return _error(
            str(error),
            status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(seconds)},
        )

    return Response(
        {
            "token": result.raw_token,
            "access": result.access,
            "expires_at": result.token.expires_at,
            "user": {
                "full_name": result.user.full_name,
                "role": result.user.role,
            },
        },
        status=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store"},
    )


@api_view(["POST"])
@permission_classes([HasSetupOrFullAccess])
def logout_view(request):
    """POST /api/auth/logout/ (piece 2d-3): cancel the token of this request.

    Only a person with a valid token gets in (the project's default
    authentication), and a setup-access device may log out too. 401 for no
    token, a wrong token, an expired token or one already cancelled. Other
    tokens of the same person are not touched. The reply is 204, with no body.
    """
    logout(request.auth.token, request.auth.device)
    return Response(status=status.HTTP_204_NO_CONTENT)