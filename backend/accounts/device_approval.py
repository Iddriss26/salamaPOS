"""Approving and rejecting a pending device (Decision 8).

approve_device: the owner, using an already authorized device of the same shop,
approves a pending device. It needs the pairing code shown on the new device AND
the owner's password. reject_device: the owner rejects a pending device with a
written reason; nothing else is needed, because rejecting only removes access.

The approving device must be taken from the verified login of the caller, never
from anything the app sends in a request. That rule belongs to the API layer.

Order of checks for approval:
1. Cheap checks, with nothing counted: the actor is an active owner
   (devices.manage), the approving device is authorized and in the same shop, and
   the target is a pending device of that shop.
2. The pairing code, then the password. Both are checked BEFORE this function's
   own transaction opens, so wrong attempts are counted even when the approval is
   refused. A stranger with no code never reaches a password guess.
3. One transaction: lock both devices, check them again (the situation may have
   changed since step 2), authorize the target, clear its code, and write the
   audit record.
4. A refusal is logged as denied AFTER everything above has ended.

Callers must pass users and devices loaded fresh from the database.
"""
import uuid

from django.db import transaction
from django.utils import timezone

from accounts.access import has_permission
from accounts.models import Device, User
from accounts.pairing import check_pairing_code
from accounts.password_check import (
    PasswordCheckLocked,
    PasswordCheckNotAllowed,
    verify_current_password,
)
from audit.services import record, record_denied

MAX_REJECTION_REASON_LENGTH = 500

_APPROVE_FIELDS = [
    "status", "authorized_at", "authorized_by", "authorized_via",
    "pairing_code_hash", "pairing_code_expires_at", "pairing_attempts", "updated_at",
]
_REJECT_FIELDS = [
    "status", "deactivated_at", "deactivated_by",
    "pairing_code_hash", "pairing_code_expires_at", "pairing_attempts", "updated_at",
]


class DeviceApprovalError(Exception):
    """Base class: the request is refused. label is a short word for the audit."""

    label = "refused"


class ApprovalNotAllowed(DeviceApprovalError):
    label = "not_allowed"


class InvalidApprovalTarget(DeviceApprovalError):
    label = "invalid_target"


class WrongPairingCode(DeviceApprovalError):
    label = "wrong_pairing_code"


class WrongPassword(DeviceApprovalError):
    label = "wrong_password"


class ApprovalLocked(DeviceApprovalError):
    label = "locked"

    def __init__(self, locked_until):
        super().__init__("Too many wrong passwords. Try again later.")
        self.locked_until = locked_until


class InvalidReason(Exception):
    """A rejection needs a written reason of 1 to 500 characters. Not logged."""


_REFUSALS = (
    ApprovalNotAllowed, InvalidApprovalTarget, WrongPairingCode,
    WrongPassword, ApprovalLocked,
)


def _check_people_and_devices(actor, approving_device, device_id):
    if not has_permission(actor, "devices.manage"):
        raise ApprovalNotAllowed("This request is not allowed.")
    if (
        not isinstance(approving_device, Device)
        or approving_device.pk is None
        or not Device.objects.filter(
            pk=approving_device.pk, business_id=actor.business_id,
            status=Device.Status.AUTHORIZED,
        ).exists()
    ):
        raise ApprovalNotAllowed("This request is not allowed.")
    if (
        not isinstance(device_id, uuid.UUID)
        or not Device.objects.filter(
            pk=device_id, business_id=actor.business_id,
            status=Device.Status.PENDING,
        ).exists()
    ):
        raise InvalidApprovalTarget("This device cannot be handled.")


def _lock_and_recheck(actor, approving_device, device_id):
    fresh_actor = User.objects.select_related("business").get(pk=actor.pk)
    locked = {
        device.pk: device
        for device in Device.objects.select_for_update()
        .filter(
            pk__in=[approving_device.pk, device_id],
            business_id=fresh_actor.business_id,
        )
        .order_by("pk")
    }
    approving = locked.get(approving_device.pk)
    target = locked.get(device_id)
    if (
        not has_permission(fresh_actor, "devices.manage")
        or approving is None
        or approving.status != Device.Status.AUTHORIZED
    ):
        raise ApprovalNotAllowed("This request is not allowed.")
    if target is None or target.status != Device.Status.PENDING:
        raise InvalidApprovalTarget("This device cannot be handled.")
    return fresh_actor, approving, target


def _clear_code(device):
    device.pairing_code_hash = ""
    device.pairing_code_expires_at = None
    device.pairing_attempts = 0


def _clean_reason(reason):
    if not isinstance(reason, str):
        raise InvalidReason("A written reason is required.")
    reason = reason.strip()
    if not reason or len(reason) > MAX_REJECTION_REASON_LENGTH:
        raise InvalidReason("The reason must be 1 to 500 characters.")
    return reason


def _log_denied(action, error, actor, approving_device, device_id):
    real_actor = actor if isinstance(actor, User) and actor.pk is not None else None
    device = None
    if (
        real_actor is not None
        and real_actor.business_id is not None
        and isinstance(approving_device, Device)
        and not approving_device._state.adding
        and approving_device.business_id == real_actor.business_id
    ):
        device = approving_device
    record_denied(
        action=action,
        actor=real_actor,
        actor_name="Unknown" if real_actor is None else None,
        device=device,
        target_type="device",
        target_id=device_id if isinstance(device_id, uuid.UUID) else None,
        new_value={"refusal": error.label},
    )


def approve_device(
    *, actor, approving_device, device_id, pairing_code, password,
    now=None, created_at_device=None,
):
    """Approve a pending device. Returns the approved device."""
    now = now or timezone.now()
    try:
        _check_people_and_devices(actor, approving_device, device_id)

        if not check_pairing_code(
            business_id=actor.business_id, device_id=device_id,
            code=pairing_code, now=now,
        ):
            raise WrongPairingCode("The pairing code is not right.")

        try:
            password_ok = verify_current_password(
                actor=actor, password=password, now=now
            )
        except PasswordCheckLocked as error:
            raise ApprovalLocked(error.locked_until) from None
        except PasswordCheckNotAllowed:
            raise ApprovalNotAllowed("This request is not allowed.") from None
        if not password_ok:
            raise WrongPassword("The password is not right.")

        with transaction.atomic():
            fresh_actor, approving, target = _lock_and_recheck(
                actor, approving_device, device_id
            )
            target.status = Device.Status.AUTHORIZED
            target.authorized_at = now
            target.authorized_by = fresh_actor
            target.authorized_via = Device.AuthorizedVia.OWNER_APPROVAL
            _clear_code(target)
            target.save(update_fields=_APPROVE_FIELDS)
            record(
                action="device.authorized", actor=fresh_actor, device=approving,
                target_type="device", target_id=target.id,
                previous_value={"status": "pending"},
                new_value={"status": "authorized", "method": "owner_approval"},
                created_at_device=created_at_device,
            )
        return target
    except _REFUSALS as error:
        _log_denied("device.authorized", error, actor, approving_device, device_id)
        raise


def reject_device(
    *, actor, approving_device, device_id, reason,
    now=None, created_at_device=None,
):
    """Reject a pending device. Returns the rejected (deactivated) device."""
    now = now or timezone.now()
    try:
        _check_people_and_devices(actor, approving_device, device_id)
        reason = _clean_reason(reason)

        with transaction.atomic():
            fresh_actor, approving, target = _lock_and_recheck(
                actor, approving_device, device_id
            )
            target.status = Device.Status.DEACTIVATED
            target.deactivated_at = now
            target.deactivated_by = fresh_actor
            _clear_code(target)
            target.save(update_fields=_REJECT_FIELDS)
            record(
                action="device.rejected", actor=fresh_actor, device=approving,
                target_type="device", target_id=target.id,
                previous_value={"status": "pending"},
                new_value={"status": "deactivated"},
                reason=reason, created_at_device=created_at_device,
            )
        return target
    except _REFUSALS as error:
        _log_denied("device.rejected", error, actor, approving_device, device_id)
        raise