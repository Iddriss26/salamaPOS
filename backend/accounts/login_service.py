"""The login service. Step 1: the password (piece 2c-2a).

check_login_password finds the person from the typed phone number and checks
the password. It is NOT a complete login. It does not look at whether the
person or the shop is active, and it does not look at the device. The next
piece adds those, and the token.

Rules, in this order:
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
   NOT wrap this function in a larger transaction, because if that were rolled
   back, the wrong tries would be forgotten and guessing would never be
   limited. (Django's ATOMIC_REQUESTS must stay off.)
8. Audit (decision): only the start of a lock is recorded, once per lock, as a
   refused auth.login by "Unknown". Unknown numbers, single wrong passwords and
   attempts during a lock are NOT recorded, because the audit trail can never
   be cleaned and strangers could fill it. If writing the record fails, the
   error is raised and not hidden; the lock itself is already saved.
9. Phone numbers and passwords never go into the audit record or any message.
"""
from datetime import timedelta
from functools import lru_cache

from django.contrib.auth.hashers import check_password, make_password
from django.db import transaction
from django.utils import timezone

from accounts.models import User
from audit.services import record_denied
from core.phone import normalize_phone

# Decision: 5 wrong tries, then login is locked for 10 minutes.
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCK_DURATION = timedelta(minutes=10)
MAX_PASSWORD_LENGTH = 1024

_USER_FIELDS = ["login_failures", "login_locked_until", "updated_at"]


class LoginRefused(Exception):
    """The number or the password is not correct. One message for every cause."""

    def __init__(self):
        super().__init__("The phone number or password is not correct.")


class LoginLocked(Exception):
    """Too many wrong tries. Login is locked until locked_until."""

    def __init__(self, locked_until):
        super().__init__("Too many wrong tries. Try again later.")
        self.locked_until = locked_until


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