"""Re-entering the password while logged in (Decision 8: approving a device
needs the owner's password AND a pairing code).

This is NOT for login itself, which gets its own protection later.

Rules, in this order:
1. The user is reloaded and must be active, and if they belong to a shop, that
   shop must be active. A platform admin (no shop) may check their own password.
2. A lock that has not ended is refused BEFORE any password hashing is done. An
   expired lock is cleared and the counter starts fresh.
3. A password that is not text, is empty, or is longer than MAX_PASSWORD_LENGTH
   counts as wrong without being hashed.
4. A wrong attempt adds one. MAX_PASSWORD_ATTEMPTS wrong attempts lock the check
   for LOCK_DURATION and reset the counter. A correct password resets it.
5. Everything runs in one transaction with the user's row locked, so two
   simultaneous guesses cannot both slip past the limit.
6. The counter is saved by this function's own transaction. The caller MUST call
   it BEFORE opening any larger transaction, because inside one that is later
   rolled back, the counter would be rolled back too and guessing would never be
   limited.
7. Nothing here writes to the audit trail.
"""
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from accounts.models import User

MAX_PASSWORD_ATTEMPTS = 5
LOCK_DURATION = timedelta(minutes=15)
MAX_PASSWORD_LENGTH = 1024

_FIELDS = ["password_check_failures", "password_check_locked_until", "updated_at"]


class PasswordCheckNotAllowed(Exception):
    """This person cannot re-enter a password (inactive, suspended shop or unknown)."""


class PasswordCheckLocked(Exception):
    """Too many wrong passwords. The check is locked until locked_until."""

    def __init__(self, locked_until):
        super().__init__("Too many wrong passwords. Try again later.")
        self.locked_until = locked_until


@transaction.atomic
def verify_current_password(*, actor, password, now=None):
    """Return True if the password is right, False if it is wrong."""
    if actor is None or not getattr(actor, "is_authenticated", False) or actor.pk is None:
        raise PasswordCheckNotAllowed("This person cannot re-enter a password.")
    user = User.objects.select_for_update().filter(pk=actor.pk).first()
    if user is None or not user.is_active:
        raise PasswordCheckNotAllowed("This person cannot re-enter a password.")
    if user.business_id is not None and not user.business.is_active:
        raise PasswordCheckNotAllowed("This person cannot re-enter a password.")

    now = now or timezone.now()
    dirty = False
    if user.password_check_locked_until is not None:
        if now < user.password_check_locked_until:
            raise PasswordCheckLocked(user.password_check_locked_until)
        user.password_check_locked_until = None
        user.password_check_failures = 0
        dirty = True

    correct = (
        isinstance(password, str)
        and 0 < len(password) <= MAX_PASSWORD_LENGTH
        and user.check_password(password)
    )

    if correct:
        if user.password_check_failures:
            user.password_check_failures = 0
            dirty = True
        if dirty:
            user.save(update_fields=_FIELDS)
        return True

    user.password_check_failures += 1
    if user.password_check_failures >= MAX_PASSWORD_ATTEMPTS:
        user.password_check_failures = 0
        user.password_check_locked_until = now + LOCK_DURATION
    user.save(update_fields=_FIELDS)
    return False