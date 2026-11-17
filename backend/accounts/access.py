"""The one central permission check (Decision 9).

Every part of SalamaPOS (API, services, sync, AI layer) must ask
has_permission(user, name) and never test a role directly.

Rules, in this order:
1. An unknown permission name raises UnknownPermission, even for users who
   would be denied anyway, so a typo can never hide.
2. Nobody logged in, a deactivated user, a user without a shop (a platform
   admin), or a user in a suspended shop is denied everything.
3. The owner passes every check.
4. A manager passes only what has been granted, and never an owner-only
   permission, even if a grant row somehow exists.

Callers must pass a user loaded fresh from the database for each request.
This function trusts the object it is given.
"""
from accounts.models import PermissionGrant, User
from accounts.permissions import Kind, get_permission


def has_permission(user, name):
    permission = get_permission(name)  # raises UnknownPermission for a bad name

    if user is None or not getattr(user, "is_authenticated", False):
        return False
    if not user.is_active:
        return False

    business = user.business
    if business is None or not business.is_active:
        return False

    if user.role == User.Role.OWNER:
        return True

    if user.role == User.Role.MANAGER:
        if permission.kind is Kind.OWNER_ONLY:
            return False
        return PermissionGrant.objects.filter(user=user, permission=name).exists()

    return False