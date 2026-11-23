"""Business rules for registering devices (Decision 8).

register_device: any active user of an active shop registers a device. It is
created PENDING. register_first_device: the owner registers the shop's first
device, which is authorized automatically, but only when the shop has no
device at all. It must only be called from owner sign-up, after the phone is
verified, and the API must never expose it directly.

Rules:
1. The app chooses the device id (a UUID). If that id is already registered to
   the SAME shop, the existing device is returned and nothing new is written, so
   a retry is safe. An id registered to ANOTHER shop is refused, without saying
   which shop holds it.
2. The shop row is locked during registration, so requests for one shop take
   turns. Two simultaneous registrations of the same new id could still make
   one of them fail with an error; a retry then returns the existing device.
3. A shop that has any device, even a pending or deactivated one, gets no
   automatic first device.
4. Success is written to the audit trail inside the same transaction, so a
   failed audit write undoes the registration. Refusals are not logged.

Callers must pass a user loaded fresh from the database for each request.
"""
import uuid

from django.db import transaction
from django.utils import timezone

from accounts.models import Business, Device, User
from audit.services import record


class DeviceServiceError(Exception):
    """Base class: the request breaks a device rule."""


class DeviceActorNotAllowed(DeviceServiceError):
    """The person may not register a device."""


class DeviceIdTaken(DeviceServiceError):
    """That device id cannot be used."""


class FirstDeviceNotAllowed(DeviceServiceError):
    """The shop already has a device, so none is authorized automatically."""


class InvalidDeviceDetails(DeviceServiceError):
    """The device id, name or platform is not acceptable."""


def _require_active_shop_user(actor):
    if (
        actor is None
        or not getattr(actor, "is_authenticated", False)
        or not actor.is_active
        or actor.business_id is None
        or not actor.business.is_active
    ):
        raise DeviceActorNotAllowed(
            "Only an active user of an active shop may register a device."
        )


def _clean_details(device_id, name, platform):
    if not isinstance(device_id, uuid.UUID):
        raise InvalidDeviceDetails("The device id must be a UUID.")
    name = (name or "").strip()
    if not name or len(name) > 100:
        raise InvalidDeviceDetails("The device name must be 1 to 100 characters.")
    if platform not in Device.Platform.values:
        raise InvalidDeviceDetails("The platform must be android, windows or web.")
    return name


def _lock_business(actor):
    return Business.objects.select_for_update().get(pk=actor.business_id)


@transaction.atomic
def register_device(*, actor, device_id, name, platform, created_at_device=None):
    """Register a pending device. Returns (device, created)."""
    _require_active_shop_user(actor)
    name = _clean_details(device_id, name, platform)
    business = _lock_business(actor)

    existing = Device.objects.filter(pk=device_id).first()
    if existing is not None:
        if existing.business_id != business.id:
            raise DeviceIdTaken("This device id cannot be used.")
        return existing, False

    device = Device.objects.create(
        id=device_id, business=business, name=name, platform=platform,
        registered_by=actor,
    )
    record(
        action="device.registered", actor=actor, business=business,
        device=device, target_type="device", target_id=device.id,
        new_value={"name": name, "platform": platform, "status": "pending"},
        created_at_device=created_at_device,
    )
    return device, True


@transaction.atomic
def register_first_device(*, actor, device_id, name, platform, created_at_device=None):
    """Register the shop's first device, authorized automatically.

    Returns (device, created). Only for owner sign-up.
    """
    _require_active_shop_user(actor)
    if actor.role != User.Role.OWNER:
        raise DeviceActorNotAllowed("Only the owner registers the shop's first device.")
    name = _clean_details(device_id, name, platform)
    business = _lock_business(actor)

    existing = Device.objects.filter(pk=device_id).first()
    if existing is not None:
        if existing.business_id != business.id:
            raise DeviceIdTaken("This device id cannot be used.")
        if existing.authorized_via == Device.AuthorizedVia.FIRST_DEVICE:
            return existing, False
        raise FirstDeviceNotAllowed("This shop already has a device.")
    if Device.objects.filter(business=business).exists():
        raise FirstDeviceNotAllowed("This shop already has a device.")

    device = Device.objects.create(
        id=device_id, business=business, name=name, platform=platform,
        registered_by=actor, status=Device.Status.AUTHORIZED,
        authorized_at=timezone.now(),
        authorized_via=Device.AuthorizedVia.FIRST_DEVICE,
    )
    record(
        action="device.registered", actor=actor, business=business,
        device=device, target_type="device", target_id=device.id,
        new_value={"name": name, "platform": platform, "status": "authorized"},
        created_at_device=created_at_device,
    )
    record(
        action="device.authorized", actor_name="System", business=business,
        device=device, target_type="device", target_id=device.id,
        new_value={"status": "authorized", "method": "first_device"},
        created_at_device=created_at_device,
    )
    return device, True