"""Who is calling? (piece 2d-1)

Every request that carries "Authorization: Bearer <token>" is checked here.

Rules:
1. The token is checked live by check_token (person active, shop active, not
   expired, not cancelled).
2. The device is looked up in the database on EVERY request, and the access
   level follows its current status (see access_for_device). Deactivating a
   device stops its old tokens at once. The level is never stored in a token.
3. A missing header means "nobody": request.user is None (never Django's
   AnonymousUser) and request.auth is None.
4. A header that is present but wrong gets one general answer. It never says
   whether the token was unknown, cancelled, expired, or the device was
   refused.
5. Only the "Bearer" scheme is understood. Anything else counts as no header.
"""
from dataclasses import dataclass

from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import AuthenticationFailed

from accounts.login_service import access_for_device
from accounts.models import Device
from accounts.tokens import check_token

NOT_LOGGED_IN = "You are not logged in."


@dataclass(frozen=True)
class RequestAccess:
    """What the server knows about the caller. Available as request.auth."""

    token: object    # the AuthToken row
    device: object   # the Device row, or None for a device not registered yet
    access: str      # ACCESS_FULL or ACCESS_SETUP


class TokenAuthentication(BaseAuthentication):
    keyword = b"bearer"

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if not parts or parts[0].lower() != self.keyword:
            return None
        if len(parts) != 2:
            raise AuthenticationFailed(NOT_LOGGED_IN)
        try:
            raw_token = parts[1].decode("ascii")
        except UnicodeDecodeError:
            raise AuthenticationFailed(NOT_LOGGED_IN) from None

        token = check_token(raw_token)
        if token is None:
            raise AuthenticationFailed(NOT_LOGGED_IN)

        device = Device.objects.filter(pk=token.device_id).first()
        access = access_for_device(token.user, device)
        if access is None:
            raise AuthenticationFailed(NOT_LOGGED_IN)

        return token.user, RequestAccess(token=token, device=device, access=access)

    def authenticate_header(self, request):
        return "Bearer"