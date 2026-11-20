"""The one way to write audit records (Decision: audit trail).

record() writes a successful action. Call it INSIDE the same database
transaction as the action, so that either both happen or neither does.

record_denied() writes a refused attempt. Call it AFTER the refused action's
transaction has ended: a refused action is rolled back, and an audit row
written inside that transaction would be rolled back with it. This function
cannot check where it is called from, so callers must follow this rule.

Rules:
1. The action name must be in the master list (audit/actions.py).
2. A denied record is allowed only for actions marked log_denied.
3. A successful record of a sensitive action needs a written reason.
4. The actor's name is copied at that moment. With no actor, a name is needed.
5. The shop, the actor and the device must belong together. A platform admin
   (no shop) may record an action against a shop.
6. previous_value and new_value must be dictionaries holding plain JSON, and no
   key at any depth may look like a secret (password, token, phone and so on).
   Only key names are checked, not contents, so callers must be careful what
   they put in the values.
"""
import re

from audit.actions import get_action
from audit.models import AuditEntry


class AuditError(Exception):
    """Base class: the record breaks an audit rule."""


class ReasonRequired(AuditError):
    """A sensitive action needs a written reason."""


class DeniedNotLogged(AuditError):
    """Refused attempts are not logged for this action."""


class SecretInAuditValue(AuditError):
    """A value holds a key that may carry a secret."""


class InvalidAuditValue(AuditError):
    """previous_value and new_value must be dictionaries."""


class InconsistentAuditRecord(AuditError):
    """The actor, shop and device do not belong together."""


_SECRET_WORDS = frozenset(
    {
        "password", "passcode", "passwd", "token", "secret", "otp", "pin",
        "phone", "authorization", "cookie", "hash", "code", "key",
    }
)


def _is_secret_key(key):
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key))
    words = [word for word in re.split(r"[^a-z0-9]+", spaced.lower()) if word]
    return any(word in _SECRET_WORDS for word in words)


def _scan(node):
    if isinstance(node, dict):
        for key, child in node.items():
            if _is_secret_key(key):
                raise SecretInAuditValue(f"The key {str(key)!r} may hold a secret.")
            _scan(child)
    elif isinstance(node, (list, tuple)):
        for child in node:
            _scan(child)


def _check_value(value):
    if value is None:
        return
    if not isinstance(value, dict):
        raise InvalidAuditValue("Audit values must be dictionaries.")
    _scan(value)


def _write(
    *, outcome, action, actor, actor_name, business, device, target_type,
    target_id, previous_value, new_value, reason, created_at_device,
):
    definition = get_action(action)  # raises UnknownAuditAction for a bad name

    if outcome == AuditEntry.Outcome.DENIED and not definition.log_denied:
        raise DeniedNotLogged(f"Refused attempts are not logged for {action}.")

    reason = (reason or "").strip()
    if (
        outcome == AuditEntry.Outcome.SUCCESS
        and definition.reason_required
        and not reason
    ):
        raise ReasonRequired(f"A written reason is required for {action}.")

    _check_value(previous_value)
    _check_value(new_value)

    if actor is not None:
        actor_name = actor.full_name
    else:
        actor_name = (actor_name or "").strip()
        if not actor_name:
            raise InconsistentAuditRecord("A name is required when there is no actor.")

    if business is None:
        if actor is not None and actor.business_id is not None:
            business = actor.business
        elif device is not None:
            business = device.business

    if actor is not None and actor.business_id is not None:
        if business is None or actor.business_id != business.id:
            raise InconsistentAuditRecord("The actor does not belong to that shop.")
    if device is not None:
        if business is None or device.business_id != business.id:
            raise InconsistentAuditRecord("The device does not belong to that shop.")

    return AuditEntry.objects.create(
        business=business,
        actor=actor,
        actor_name=actor_name,
        device=device,
        action=action,
        target_type=target_type,
        target_id=target_id,
        previous_value=previous_value,
        new_value=new_value,
        reason=reason,
        outcome=outcome,
        created_at_device=created_at_device,
    )


def record(
    *, action, actor=None, actor_name=None, business=None, device=None,
    target_type="", target_id=None, previous_value=None, new_value=None,
    reason="", created_at_device=None,
):
    """Write a successful action. Call it inside the action's transaction."""
    return _write(
        outcome=AuditEntry.Outcome.SUCCESS, action=action, actor=actor,
        actor_name=actor_name, business=business, device=device,
        target_type=target_type, target_id=target_id,
        previous_value=previous_value, new_value=new_value, reason=reason,
        created_at_device=created_at_device,
    )


def record_denied(
    *, action, actor=None, actor_name=None, business=None, device=None,
    target_type="", target_id=None, previous_value=None, new_value=None,
    reason="", created_at_device=None,
):
    """Write a refused attempt. Call it after the refused transaction ended."""
    return _write(
        outcome=AuditEntry.Outcome.DENIED, action=action, actor=actor,
        actor_name=actor_name, business=business, device=device,
        target_type=target_type, target_id=target_id,
        previous_value=previous_value, new_value=new_value, reason=reason,
        created_at_device=created_at_device,
    )