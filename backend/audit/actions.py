"""The master list of audit actions.

Every audit record names one action from this list. An unknown name raises
UnknownAuditAction, so a typo can never create a silent, unsearchable record.

reason_required: a successful action of this kind must come with a written
reason.
log_denied: a refused attempt at this action is also recorded, with the
outcome "denied". Only sensitive actions are marked this way.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class AuditAction:
    name: str
    description: str
    reason_required: bool = False
    log_denied: bool = False


class UnknownAuditAction(ValueError):
    """An action name that is not in the master list."""


ACTIONS = (
    AuditAction("permission.granted", "A permission was granted to a manager", log_denied=True),
    AuditAction("permission.revoked", "A permission was taken from a manager", log_denied=True),
    AuditAction("permission.preset_applied", "The starter permissions were applied to a manager", log_denied=True),
    AuditAction("device.registered", "A device was registered for the shop"),
    AuditAction("device.authorized", "A device was authorized", log_denied=True),
    AuditAction("device.rejected", "A pending device was rejected", reason_required=True, log_denied=True),
    AuditAction("device.deactivated", "A device was deactivated", reason_required=True, log_denied=True),
    AuditAction("device.reactivated", "A deactivated device was reactivated", reason_required=True, log_denied=True),
    AuditAction("device.recovered_by_platform_admin", "The platform admin restored device access", reason_required=True, log_denied=True),
    AuditAction("auth.login", "A login attempt", log_denied=True),
    AuditAction("auth.logout", "A user logged out"),
    AuditAction("auth.password_reset", "A password was reset"),
    AuditAction("user.created", "A user account was created"),
    AuditAction("user.deactivated", "A user account was deactivated", reason_required=True),
    AuditAction("user.reactivated", "A user account was reactivated", reason_required=True),
    AuditAction("business.suspended", "A shop was suspended by the platform admin", reason_required=True),
    AuditAction("business.reactivated", "A suspended shop was reactivated", reason_required=True),
)

_BY_NAME = {action.name: action for action in ACTIONS}
if len(_BY_NAME) != len(ACTIONS):
    raise RuntimeError("Duplicate action name in the audit action list.")

REASON_REQUIRED_NAMES = frozenset(a.name for a in ACTIONS if a.reason_required)
LOG_DENIED_NAMES = frozenset(a.name for a in ACTIONS if a.log_denied)


def get_action(name):
    """Return the AuditAction for a name, or raise UnknownAuditAction."""
    try:
        return _BY_NAME[name]
    except KeyError:
        raise UnknownAuditAction(f"Unknown audit action: {name!r}") from None


def is_known_action(name):
    return name in _BY_NAME