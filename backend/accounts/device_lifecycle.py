"""Deactivating and reactivating a device (Decision 8).

deactivate_device: the owner, using an authorized device of the same shop,
switches off an authorized device. It needs the owner's password. The reason is
optional. The shop must always keep at least one authorized device, so a device
may deactivate itself only while another authorized device remains.

reactivate_device: needs the owner's password and a written reason. The target
must be a deactivated device that was once authorized. A rejected device was
never authorized, so it can never be reactivated. Reactivation leaves
authorized_at, authorized_by and authorized_via untouched, so the one
first-device slot never reopens.

The approving device must be taken from the verified login of the caller, never
from anything the app sends in a request. That rule belongs to the API layer.

Order of checks:
1. Cheap checks, with nothing counted: the actor is an active owner
   (devices.manage), the approving device is authorized and in the same shop, the
   target is in the right state and, for deactivation, the last-device rule.
2. The reason is validated. A bad reason is not logged and counts for nothing.
3. The password is checked BEFORE the transaction opens, so wrong attempts are
   counted even when the request is refused.
4. One transaction: lock the shop row, then the devices, check everything again,
   change the device and write the audit record. The shop row is locked so two
   simultaneous deactivations cannot leave the shop with no authorized device.
5. A refusal is logged as denied AFTER everything above has ended.

Callers must pass users and devices loaded fresh from the database.
"""
import uuid

from django.db import transaction
from django.utils import timezone

from accounts.access import has_permission
from accounts.device_approval import (
    _REFUSALS as _APPROVAL_REFUSALS,
    ApprovalLocked,
    ApprovalNotAllowed,
    DeviceApprovalError,
    InvalidApprovalTarget,
    InvalidReason,
    WrongPassword,
    _log_denied,
)
from accounts.models import Business, Device, User
from accounts.password_check import (
    PasswordCheckLocked,
    PasswordCheckNotAllowed,
    verify_current_password,
)
from audit.services import record

MAX_REASON_LENGTH = 500

_FIELDS = ["status", "deactivated_at", "deactivated_by", "updated_at"]


class LastAuthorizedDevice(DeviceApprovalError):
    """The shop must keep at least one authorized device."""

    label = "last_authorized_device"


_REFUSALS = _APPROVAL_REFUSALS + (LastAuthorizedDevice,)


def _optional_reason(reason):
    if reason is None:
        return ""
    if not isinstance(reason, str):
        raise InvalidReason("The reason must be text.")
    reason = reason.strip()
    if len(reason) > MAX_REASON_LENGTH:
        raise InvalidReason("The reason must be at most 500 characters.")
    return reason


def _required_reason(reason):
    if not isinstance(reason, str):
        raise InvalidReason("A written reason is required.")
    reason = reason.strip()
    if not reason or len(reason) > MAX_REASON_LENGTH:
        raise InvalidReason("The reason must be 1 to 500 characters.")
    return reason


def _check_actor_and_approver(actor, approving_device):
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


def _find_target(actor, device_id, status):
    if not isinstance(device_id, uuid.UUID):
        return None
    return Device.objects.filter(
        pk=device_id, business_id=actor.business_id, status=status
    ).first()


def _other_authorized_exists(business_id, excluding_pk):
    return (
        Device.objects.filter(business_id=business_id, status=Device.Status.AUTHORIZED)
        .exclude(pk=excluding_pk)
        .exists()
    )


def _check_password(actor, password, now):
    try:
        password_ok = verify_current_password(actor=actor, password=password, now=now)
    except PasswordCheckLocked as error:
        raise ApprovalLocked(error.locked_until) from None
    except PasswordCheckNotAllowed:
        raise ApprovalNotAllowed("This request is not allowed.") from None
    if not password_ok:
        raise WrongPassword("The password is not right.")


def _lock_and_recheck(actor, approving_device, device_id, status):
    fresh_actor = User.objects.select_related("business").get(pk=actor.pk)
    Business.objects.select_for_update().get(pk=fresh_actor.business_id)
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
    if target is None or target.status != status:
        raise InvalidApprovalTarget("This device cannot be handled.")
    return fresh_actor, approving, target


def deactivate_device(
    *, actor, approving_device, device_id, password, reason=None,
    now=None, created_at_device=None,
):
    """Deactivate an authorized device. Returns the deactivated device."""
    now = now or timezone.now()
    try:
        _check_actor_and_approver(actor, approving_device)
        target = _find_target(actor, device_id, Device.Status.AUTHORIZED)
        if target is None:
            raise InvalidApprovalTarget("This device cannot be handled.")
        if target.pk == approving_device.pk and not _other_authorized_exists(
            actor.business_id, target.pk
        ):
            raise LastAuthorizedDevice("The shop must keep one authorized device.")
        reason = _optional_reason(reason)
        _check_password(actor, password, now)

        with transaction.atomic():
            fresh_actor, approving, target = _lock_and_recheck(
                actor, approving_device, device_id, Device.Status.AUTHORIZED
            )
            if target.pk == approving.pk and not _other_authorized_exists(
                fresh_actor.business_id, target.pk
            ):
                raise LastAuthorizedDevice("The shop must keep one authorized device.")
            target.status = Device.Status.DEACTIVATED
            target.deactivated_at = now
            target.deactivated_by = fresh_actor
            target.save(update_fields=_FIELDS)
            record(
                action="device.deactivated", actor=fresh_actor, device=approving,
                target_type="device", target_id=target.id,
                previous_value={"status": "authorized"},
                new_value={"status": "deactivated"},
                reason=reason, created_at_device=created_at_device,
            )
        return target
    except _REFUSALS as error:
        _log_denied("device.deactivated", error, actor, approving_device, device_id)
        raise


def reactivate_device(
    *, actor, approving_device, device_id, password, reason,
    now=None, created_at_device=None,
):
    """Reactivate a deactivated device that was once authorized."""
    now = now or timezone.now()
    try:
        _check_actor_and_approver(actor, approving_device)
        target = _find_target(actor, device_id, Device.Status.DEACTIVATED)
        if target is None or target.authorized_at is None:
            raise InvalidApprovalTarget("This device cannot be handled.")
        reason = _required_reason(reason)
        _check_password(actor, password, now)

        with transaction.atomic():
            fresh_actor, approving, target = _lock_and_recheck(
                actor, approving_device, device_id, Device.Status.DEACTIVATED
            )
            if target.authorized_at is None:
                raise InvalidApprovalTarget("This device cannot be handled.")
            target.status = Device.Status.AUTHORIZED
            target.deactivated_at = None
            target.deactivated_by = None
            target.save(update_fields=_FIELDS)
            record(
                action="device.reactivated", actor=fresh_actor, device=approving,
                target_type="device", target_id=target.id,
                previous_value={"status": "deactivated"},
                new_value={"status": "authorized"},
                reason=reason, created_at_device=created_at_device,
            )
        return target
    except _REFUSALS as error:
        _log_denied("device.reactivated", error, actor, approving_device, device_id)
        raise