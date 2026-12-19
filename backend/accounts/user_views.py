"""User endpoints (Phase 1.3 onward).

Like the device views, these are front desks: they check the shape of the
request, call a service from user_services.py, and turn the answer into an HTTP
reply. The business rules stay in the services. The person and the approving
phone come from the verified token, never from the request body.

POST /api/users/ (piece 1)
  Full access only, and only the owner (users.manage). The owner adds a manager
  to the shop with the manager's phone number and first password, and the
  owner's own password. The new manager starts with no permissions.
  Body: country, phone, full_name, manager_password, owner_password (all text).
  201  the new manager: id, full_name, phone, role, is_active.
  400  missing or wrong fields, bad name, unusable phone number, or a first
       password that breaks the password rules. No wrong try is counted.
  401  no valid token.
  403  not allowed (a manager, or a setup-access phone) or the owner's password
       is wrong. 403 and not 401, so the app does not think the login ran out.
  409  this phone number cannot be used. The reply never says why.
  429  too many wrong passwords. Retry-After says how long to wait.
Error replies are one short safe message. They never hold a password.
"""
import math

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from accounts.api_permissions import HasFullAccess
from accounts.user_services import (
    InvalidUserDetails,
    OwnerPasswordLocked,
    PhoneNotAvailable,
    UserActorNotAllowed,
    WrongOwnerPassword,
    create_manager,
)
from core.phone import InvalidPhoneNumber, format_for_display

BAD_REQUEST = (
    "Send country, phone, full_name, manager_password and owner_password as text."
)


def _error(message, http_status, headers=None):
    return Response({"detail": message}, status=http_status, headers=headers)


def _user_body(user):
    return {
        "user": {
            "id": user.id,
            "full_name": user.full_name,
            "phone": format_for_display(user.phone_number),
            "role": user.role,
            "is_active": user.is_active,
        }
    }


@api_view(["POST"])
@permission_classes([HasFullAccess])
def create_user_view(request):
    data = request.data
    if not isinstance(data, dict):
        return _error(BAD_REQUEST, status.HTTP_400_BAD_REQUEST)

    fields = [
        data.get(name)
        for name in (
            "country", "phone", "full_name", "manager_password", "owner_password"
        )
    ]
    if not all(isinstance(field, str) and field for field in fields):
        return _error(BAD_REQUEST, status.HTTP_400_BAD_REQUEST)
    country, phone, full_name, manager_password, owner_password = fields

    # The person and the approving phone come from the verified token.
    try:
        manager = create_manager(
            actor=request.user,
            approving_device=request.auth.device,
            region=country,
            phone=phone,
            full_name=full_name,
            manager_password=manager_password,
            owner_password=owner_password,
        )
    except (InvalidPhoneNumber, InvalidUserDetails) as error:
        return _error(str(error), status.HTTP_400_BAD_REQUEST)
    except OwnerPasswordLocked as error:
        wait = (error.locked_until - timezone.now()).total_seconds()
        seconds = max(1, math.ceil(wait))
        return _error(
            str(error),
            status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(seconds)},
        )
    except (UserActorNotAllowed, WrongOwnerPassword) as error:
        return _error(str(error), status.HTTP_403_FORBIDDEN)
    except PhoneNotAvailable as error:
        return _error(str(error), status.HTTP_409_CONFLICT)

    return Response(_user_body(manager), status=status.HTTP_201_CREATED)