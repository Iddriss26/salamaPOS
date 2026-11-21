"""Business rules for changing permissions (Decision 9), with audit.

Rules, in this order:
1. The permission name is checked first. An unknown name raises
   UnknownPermission and an owner-only name raises NotGrantable, even for an
   actor who would be refused anyway, so a typo can never hide.
2. The actor must pass "permissions.manage" (an active owner of an active shop).
3. The target must be a manager in the same shop.
4. Granting what is already granted, or revoking what is not held, changes
   nothing, writes no audit record, and is not an error.
5. A change is written to the audit trail INSIDE the same transaction, so a
   failed audit write undoes the change.
6. A refusal (ActorNotAllowed, InvalidTarget or NotGrantable) is written as a
   denied audit record AFTER the transaction has ended, then re-raised. An
   unknown permission name is a programming mistake and is not logged.

Callers must pass users loaded fresh from the database for each request, or
None for nobody (never Django's AnonymousUser). Callers must not wrap these
functions in a transaction that is rolled back on refusal, or the denied
record would be rolled back with it.
"""
from django.db import transaction

from accounts.access import has_permission
from accounts.models import PermissionGrant, User
from accounts.permissions import STARTER_PRESET, is_grantable
from audit.services import record, record_denied


class PermissionServiceError(Exception):
    """Base class: the request breaks a permission rule."""


class ActorNotAllowed(PermissionServiceError):
    """The person making the change may not change permissions."""


class InvalidTarget(PermissionServiceError):
    """The target is not a manager in the actor's shop."""


class NotGrantable(PermissionServiceError):
    """The permission can never be granted to a manager."""


_REFUSALS = (ActorNotAllowed, InvalidTarget, NotGrantable)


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


def _log_denied(action, actor, device, target, permission):
    record_denied(
        action=action,
        actor=actor,
        actor_name="Unknown" if actor is None else None,
        device=device,
        target_type="user" if target is not None else "",
        target_id=target.id if target is not None else None,
        new_value={"permission": permission} if permission else None,
    )


@transaction.atomic
def _grant(actor, target, permission, device):
    _validate_name(permission)
    _validate_people(actor, target)
    _, created = PermissionGrant.objects.get_or_create(
        user=target, permission=permission, defaults={"granted_by": actor}
    )
    if created:
        record(
            action="permission.granted", actor=actor, device=device,
            target_type="user", target_id=target.id,
            new_value={"permission": permission},
        )
    return created


@transaction.atomic
def _revoke(actor, target, permission, device):
    _validate_name(permission)
    _validate_people(actor, target)
    deleted, _ = PermissionGrant.objects.filter(user=target, permission=permission).delete()
    if deleted:
        record(
            action="permission.revoked", actor=actor, device=device,
            target_type="user", target_id=target.id,
            previous_value={"permission": permission},
        )
    return deleted > 0


@transaction.atomic
def _apply_preset(actor, target, device):
    _validate_people(actor, target)
    granted = []
    for permission in sorted(STARTER_PRESET):
        _, created = PermissionGrant.objects.get_or_create(
            user=target, permission=permission, defaults={"granted_by": actor}
        )
        if created:
            granted.append(permission)
    if granted:
        record(
            action="permission.preset_applied", actor=actor, device=device,
            target_type="user", target_id=target.id,
            new_value={"granted": granted},
        )
    return len(granted)


def grant_permission(*, actor, target, permission, device=None):
    """Grant one permission. Returns True if it was newly granted."""
    try:
        return _grant(actor, target, permission, device)
    except _REFUSALS:
        _log_denied("permission.granted", actor, device, target, permission)
        raise


def revoke_permission(*, actor, target, permission, device=None):
    """Revoke one permission. Returns True if a grant was removed."""
    try:
        return _revoke(actor, target, permission, device)
    except _REFUSALS:
        _log_denied("permission.revoked", actor, device, target, permission)
        raise


def apply_starter_preset(*, actor, target, device=None):
    """Grant the starter permissions. Returns how many were newly granted."""
    try:
        return _apply_preset(actor, target, device)
    except _REFUSALS:
        _log_denied("permission.preset_applied", actor, device, target, None)
        raise