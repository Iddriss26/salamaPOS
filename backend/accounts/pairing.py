"""The device pairing code (Decision 8: approving a device needs the owner's
password AND a code shown on the new device).

A pending device shows a 6-digit code. The owner types it on an already
authorized device, which proves they are looking at THAT device.

Rules:
1. Only the user who registered a pending device can issue its code.
2. The code is 6 digits from a cryptographic random source. Only a keyed
   fingerprint is stored (SHA-256 over the device id and the code, keyed from
   SECRET_KEY). The device id is mixed in, so a fingerprint copied from one
   device's row does not work on another. The code is never stored or logged.
3. A code lasts 10 minutes. Five wrong tries void it. Issuing again replaces the
   code and resets the counter.
4. check_pairing_code commits its counter and returns False; it never raises
   for a wrong code. The caller MUST call it BEFORE opening its own transaction.
   If it were called inside a transaction that is later rolled back, the counter
   would be rolled back too and guessing would never be limited.
5. A correct code is NOT consumed here. The approval clears it in the same
   transaction that authorizes the device (the database refuses an authorized
   device that still holds a code).
6. Nothing here writes to the audit trail.
"""
import re
import secrets
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac

from accounts.device_services import _require_active_shop_user
from accounts.models import Device

PAIRING_CODE_LIFETIME = timedelta(minutes=10)
MAX_PAIRING_ATTEMPTS = 5

_KEY_SALT = "salamapos.device-pairing"
_CODE_PATTERN = re.compile(r"[0-9]{6}")
_FIELDS = ["pairing_code_hash", "pairing_code_expires_at", "pairing_attempts", "updated_at"]


class PairingNotAllowed(Exception):
    """The person may not pair this device (or it does not exist)."""


def _fingerprint(device_id, code):
    return salted_hmac(_KEY_SALT, f"{device_id}:{code}", algorithm="sha256").hexdigest()


def clear_pairing_code(device):
    """Remove a device's code. Pass a device row that is locked or freshly read."""
    device.pairing_code_hash = ""
    device.pairing_code_expires_at = None
    device.pairing_attempts = 0
    device.save(update_fields=_FIELDS)


@transaction.atomic
def issue_pairing_code(*, actor, device_id, now=None):
    """Issue a new code for a pending device. Returns (code, expires_at)."""
    _require_active_shop_user(actor)
    if not isinstance(device_id, uuid.UUID):
        raise PairingNotAllowed("This device cannot be paired by you.")
    device = (
        Device.objects.select_for_update()
        .filter(pk=device_id, business_id=actor.business_id)
        .first()
    )
    if (
        device is None
        or device.status != Device.Status.PENDING
        or device.registered_by_id != actor.id
    ):
        raise PairingNotAllowed("This device cannot be paired by you.")

    now = now or timezone.now()
    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = now + PAIRING_CODE_LIFETIME
    device.pairing_code_hash = _fingerprint(device.id, code)
    device.pairing_code_expires_at = expires_at
    device.pairing_attempts = 0
    device.save(update_fields=_FIELDS)
    return code, expires_at


@transaction.atomic
def check_pairing_code(*, business_id, device_id, code, now=None):
    """Return True if the code is right. A wrong code counts as an attempt.

    Call this BEFORE opening any larger transaction (see the module notes).
    """
    if not isinstance(device_id, uuid.UUID):
        return False
    device = (
        Device.objects.select_for_update()
        .filter(pk=device_id, business_id=business_id)
        .first()
    )
    if (
        device is None
        or device.status != Device.Status.PENDING
        or not device.pairing_code_hash
    ):
        return False

    now = now or timezone.now()
    if device.pairing_code_expires_at is None or now >= device.pairing_code_expires_at:
        clear_pairing_code(device)
        return False

    candidate = code if isinstance(code, str) and _CODE_PATTERN.fullmatch(code) else None
    if candidate is not None and constant_time_compare(
        device.pairing_code_hash, _fingerprint(device.id, candidate)
    ):
        return True

    device.pairing_attempts += 1
    if device.pairing_attempts >= MAX_PAIRING_ATTEMPTS:
        clear_pairing_code(device)
    else:
        device.save(update_fields=["pairing_attempts", "updated_at"])
    return False