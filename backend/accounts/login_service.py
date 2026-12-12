"""The login service (pieces 2c-2a and 2c-2b).

login() is the complete login. It returns a token and the access level, or it
raises. check_login_password() is its first step (the password).

Password rules (piece 2c-2a), in this order:
1. The typed number is turned into the stored form. A number that cannot be
   understood raises InvalidPhoneNumber (its message is safe to show) and does
   not count as a wrong try.
2. An unknown number gets a dummy password check, so it takes about as long as
   a real one, and then the same LoginRefused as a wrong password.
3. A lock that has not ended is refused BEFORE any password work. A lock that
   has ended is cleared and counting starts fresh.
4. A password that is not text, is empty, or is longer than
   MAX_PASSWORD_LENGTH counts as wrong without being hashed.
5. A wrong password adds one. MAX_LOGIN_ATTEMPTS wrong tries lock login for
   LOGIN_LOCK_DURATION and reset the counter. A correct password resets it.
6. The person's row is locked while this runs, so two simultaneous guesses
   cannot both slip past the limit.
7. The counter is saved by this function's own transaction. The caller must
   NOT wrap login() or check_login_password() in a larger transaction, because
   if that were rolled back, the wrong tries would be forgotten and guessing
   would never be limited. (Django's ATOMIC_REQUESTS must stay off.)

Rules for the rest of login (piece 2c-2b), after the password is correct:
8. A platform admin (no shop), an inactive person, or a person in a suspended
   shop is refused with the same LoginRefused as a wrong password.
9. The device decides the access level. It is looked up in the database, never
   believed from the app:
   - a device of another shop, or a deactivated device: refused;
   - a new (unknown) or pending device: "setup" access;
   - an authorized device of this shop: "full" access.
   The device is looked at only AFTER the password is correct, so a stranger
   learns nothing about devices.
10. The token and the success record are saved in one transaction, so a token
    never exists without its record.

Audit (decision): these are recorded as a refused auth.login by "Unknown",
pointing at the account: the start of a lock, and any refusal after a correct
password. Unknown numbers, single wrong passwords and attempts during a lock
are NOT recorded, because the audit trail can never be cleaned and strangers
could fill it. A person who knows the password can still repeat a refusal; that
is a known limit. If writing a record fails, the error is raised and not
hidden. Phone numbers, passwords and tokens never go into any record or message.
"""
import uuid
from dataclasses import dataclass
from datetime import timedelta
from functools import lru_cache

from django.contrib.auth.hashers import check_password, make_password
from django.db import transaction
from django.utils import timezone

from accounts.models import Device, User
from accounts.tokens import TokenNotAllowed, issue_token, revoke_token
from audit.services import record, record_denied
from core.phone import normalize_phone

# Decision: 5 wrong tries, then login is locked for 10 minutes.
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCK_DURATION = timedelta(minutes=10)
MAX_PASSWORD_LENGTH = 1024

_USER_FIELDS = ["login_failures", "login_locked_until", "updated_at"]

ACCESS_FULL = "full"
ACCESS_SETUP = "setup"


class LoginRefused(Exception):
    """The number or the password is not correct. One message for every cause."""

    def __init__(self):
        super().__init__("The phone number or password is not correct.")


class LoginLocked(Exception):
    """Too many wrong tries. Login is locked until locked_until."""

    def __init__(self, locked_until):
        super().__init__("Too many wrong tries. Try again later.")
        self.locked_until = locked_until


class LoginDeviceNotAllowed(Exception):
    """The password is right, but this device cannot be used to log in."""

    def __init__(self):
        super().__init__("This device cannot be used to log in. Contact the shop owner.")


class InvalidLoginDevice(ValueError):
    """The device id sent by the app is not a UUID."""


@dataclass(frozen=True)
class LoginResult:
    raw_token: str   # the only copy that will ever exist: give it to the app once
    token: object    # the AuthToken row
    user: object
    device: object   # the Device row, or None for a device not registered yet
    access: str      # ACCESS_FULL or ACCESS_SETUP


@lru_cache(maxsize=1)
def _dummy_hash():
    return make_password("not-a-real-password")


def _burn_time(password):
    """Do one real password check against a fake hash (rule 2)."""
    check_password(password, _dummy_hash())


def check_login_password(region, typed_phone, password, now=None):
    """Return the User if the password is right. Otherwise raise.

    Raises InvalidPhoneNumber, LoginRefused or LoginLocked.
    """
    stored_phone = normalize_phone(region, typed_phone)
    now = now or timezone.now()
    can_be_checked = (
        isinstance(password, str) and 0 < len(password) <= MAX_PASSWORD_LENGTH
    )

    password_ok = False
    lock_started = False
    with transaction.atomic():
        user = (
            User.objects.select_for_update()
            .filter(phone_number=stored_phone)
            .first()
        )
        if user is not None:
            changed = False
            if user.login_locked_until is not None:
                if user.login_locked_until > now:
                    raise LoginLocked(user.login_locked_until)
                user.login_locked_until = None
                user.login_failures = 0
                changed = True

            if can_be_checked and user.check_password(password):
                password_ok = True
                if user.login_failures:
                    user.login_failures = 0
                    changed = True
            else:
                user.login_failures += 1
                changed = True
                if user.login_failures >= MAX_LOGIN_ATTEMPTS:
                    user.login_locked_until = now + LOGIN_LOCK_DURATION
                    user.login_failures = 0
                    lock_started = True

            if changed:
                user.save(update_fields=_USER_FIELDS)

    # The transaction has ended here, so the counter is safely saved.
    if user is None:
        if can_be_checked:
            _burn_time(password)
        raise LoginRefused()

    if lock_started:
        record_denied(
            action="auth.login",
            actor_name="Unknown",
            business=user.business,
            target_type="user",
            target_id=user.id,
            new_value={"event": "login_locked"},
        )
        raise LoginLocked(user.login_locked_until)

    if not password_ok:
        raise LoginRefused()
    return user


def _record_refusal(user, cause):
    """Record a refusal after a CORRECT password (never contains secrets)."""
    record_denied(
        action="auth.login",
        actor_name="Unknown",
        business=user.business,
        target_type="user",
        target_id=user.id,
        new_value={"event": "login_refused", "cause": cause},
    )


def _why_not_allowed(user):
    if user.business_id is None:
        return "platform_admin"
    if not user.is_active:
        return "person_inactive"
    if not user.business.is_active:
        return "shop_inactive"
    return None


def access_for_device(user, device):
    """The access level this person gets on this device.

    Returns ACCESS_FULL, ACCESS_SETUP, or None if the device may not be used.
    device is the Device row from the database, or None if the device is not
    registered yet. Login and every later request use this one function, so
    they can never disagree.
    """
    if device is None:
        return ACCESS_SETUP
    if (
        device.business_id != user.business_id
        or device.status == Device.Status.DEACTIVATED
    ):
        return None
    if device.status == Device.Status.AUTHORIZED:
        return ACCESS_FULL
    return ACCESS_SETUP


def login(region, typed_phone, password, device_id, now=None):
    """Log a person in. Returns a LoginResult, or raises.

    Raises InvalidLoginDevice, InvalidPhoneNumber, LoginRefused, LoginLocked or
    LoginDeviceNotAllowed. device_id must already be a uuid.UUID.
    """
    if not isinstance(device_id, uuid.UUID):
        raise InvalidLoginDevice("The device id must be a UUID.")
    now = now or timezone.now()

    user = check_login_password(region, typed_phone, password, now=now)

    cause = _why_not_allowed(user)
    if cause is not None:
        _record_refusal(user, cause)
        raise LoginRefused()

    device = Device.objects.filter(pk=device_id).first()
    access = access_for_device(user, device)
    if access is None:
        _record_refusal(user, "device_not_allowed")
        raise LoginDeviceNotAllowed()

    try:
        with transaction.atomic():
            raw_token, token = issue_token(user=user, device_id=device_id, now=now)
            record(
                action="auth.login",
                actor=user,
                business=user.business,
                device=device,
                new_value={"access": access},
            )
    except TokenNotAllowed:
        # The person was deactivated a moment ago. Nothing was saved.
        raise LoginRefused() from None

    return LoginResult(
        raw_token=raw_token, token=token, user=user, device=device, access=access,
    )
    

def logout(token, device=None, now=None):
    """Log out: cancel this one token and record it, in one transaction.

    token is the AuthToken row of the request. device is the Device row, or
    None for a device not registered yet. Other tokens of the same person are
    not touched.

    Returns True if the token was cancelled now. Returns False, and writes no
    record, if it was already cancelled ("no change means no audit record").
    If the record cannot be written, the cancellation is undone and the error
    is raised, so a cancelled token never exists without its record.
    """
    with transaction.atomic():
        if not revoke_token(token, now=now):
            return False
        record(
            action="auth.logout",
            actor=token.user,
            business=token.user.business,
            device=device,
        )
    return True    