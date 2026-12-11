"""Who may enter? (piece 2d-1)

The project's default is HasFullAccess, so every new endpoint is closed unless
it says otherwise. A request with no valid token gets 401. A person who is
logged in but has only setup access gets 403 on a full-access endpoint.
"""
from rest_framework.permissions import BasePermission

from accounts.login_service import ACCESS_FULL, ACCESS_SETUP


def _access(request):
    return getattr(request.auth, "access", None)


class HasFullAccess(BasePermission):
    """Logged in on an authorized device of the person's shop."""

    def has_permission(self, request, view):
        return request.user is not None and _access(request) == ACCESS_FULL


class HasSetupOrFullAccess(BasePermission):
    """Logged in on any allowed device, including a new or pending one."""

    def has_permission(self, request, view):
        return request.user is not None and _access(request) in (
            ACCESS_FULL,
            ACCESS_SETUP,
        )