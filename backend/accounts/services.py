"""Business rules for changing permissions (Decision 9).

Rules, in this order:
1. The permission name is checked first. An unknown name raises
   UnknownPermission and an owner-only name raises NotGrantable, even for an
   actor who would be refused anyway, so a typo can never hide.
2. The actor must pass "permissions.manage" (an active owner of an active shop).
3. The target must be a manager in the same shop.
4. Granting what is already granted, or revoking what is not held, changes
   nothing and is not an error.

Callers must pass users loaded fresh from the database for each request.
Audit logging will be added when the audit trail exists.
"""
from django.db import transaction

from accounts.access import has_permission
from accounts.models import PermissionGrant, User
from accounts.permissions import STARTER_PRESET, is_grantable


class PermissionServiceError(Exception):
    """Base class: the request breaks a permission rule."""


class ActorNotAllowed(PermissionServiceError):
    """The person making the change may not change permissions."""


class InvalidTarget(PermissionServiceError):
    """The target is not a manager in the actor's shop."""


class NotGrantable(PermissionServiceError):
    """The permission can never be granted to a manager."""


def _validate_name(permission):
    # is_grantable raises UnknownPermission for a name that is not listed.
    if not is_grantable(permission):
        raise NotGrantable("Owner-only permissions can never be granted.")


def _validate_people(actor, target):
    if not has_permission(actor, "permissions.manage"):
        raise ActorNotAllowed("Only an active owner may change permissions.")
    if (
        target is None
        or target.role != User.Role.MANAGER
        or target.business_id != actor.business_id
    ):
        raise InvalidTarget("Permissions can only be changed for a manager in the same shop.")


@transaction.atomic
def grant_permission(*, actor, target, permission):
    """Grant one permission. Returns True if it was newly granted."""
    _validate_name(permission)
    _validate_people(actor, target)
    _, created = PermissionGrant.objects.get_or_create(
        user=target, permission=permission, defaults={"granted_by": actor}
    )
    return created


@transaction.atomic
def revoke_permission(*, actor, target, permission):
    """Revoke one permission. Returns True if a grant was removed."""
    _validate_name(permission)
    _validate_people(actor, target)
    deleted, _ = PermissionGrant.objects.filter(user=target, permission=permission).delete()
    return deleted > 0


@transaction.atomic
def apply_starter_preset(*, actor, target):
    """Grant the starter permissions. Returns how many were newly granted."""
    _validate_people(actor, target)
    created_count = 0
    for permission in sorted(STARTER_PRESET):
        _, created = PermissionGrant.objects.get_or_create(
            user=target, permission=permission, defaults={"granted_by": actor}
        )
        created_count += created
    return created_count