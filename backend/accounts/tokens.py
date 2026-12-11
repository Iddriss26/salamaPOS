"""Login tokens: issue, check and cancel (Decision: database tokens).

A token is a long random secret that the app shows on every request. Only a
SHA-256 fingerprint of it is stored (see AuthToken), so a stolen database
cannot give back a usable token. The real token is returned once, by
issue_token, and is never stored or logged.

Rules:
1. Tokens are for people who belong to an active shop. A platform admin (no
   shop) never holds one.
2. check_token looks at the user and the shop LIVE on every call. A person who
   is deactivated, or whose shop is suspended, is refused at once.
3. A wrong token is never an error. check_token returns None for anything that
   is not a good token, and never says why.
4. A token stops working AT its expiry time, not after it.
5. The access level (full or setup) is NOT decided here. It follows the
   device's current status, which the caller reads from the database.
6. Nothing here writes to the audit trail. Login and logout records come in
   the login service.
7. Callers pass times with the "now" argument only in tests.
"""
import hashlib
import re
import secrets
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from accounts.models import AuthToken, User

# Decision: tokens last 14 days. Change it here and nowhere else.
TOKEN_LIFETIME = timedelta(days=14)

_TOKEN_BYTES = 32
# secrets.token_urlsafe(32) is always exactly 43 of these characters.
_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


class TokenNotAllowed(Exception):
    """A token cannot be issued for this person or device."""


def _fingerprint(raw_token):
    return hashlib.sha256(raw_token.encode("ascii")).hexdigest()


def _may_hold_token(user):
    return (
        user is not None
        and user.is_active
        and user.business_id is not None
        and user.business.is_active
    )


def issue_token(*, user, device_id, now=None):
    """Make a token. Returns (raw_token, auth_token_row).

    raw_token is the only copy that will ever exist. Give it to the app once.
    """
    if not isinstance(device_id, uuid.UUID):
        raise TokenNotAllowed("A token cannot be issued for this device.")

    fresh_user = None
    if user is not None and getattr(user, "pk", None) is not None:
        fresh_user = (
            User.objects.select_related("business").filter(pk=user.pk).first()
        )
    if not _may_hold_token(fresh_user):
        raise TokenNotAllowed("A token cannot be issued for this person.")

    now = now or timezone.now()
    raw_token = secrets.token_urlsafe(_TOKEN_BYTES)
    row = AuthToken.objects.create(
        user=fresh_user,
        token_hash=_fingerprint(raw_token),
        device_id=device_id,
        expires_at=now + TOKEN_LIFETIME,
    )
    return raw_token, row


def check_token(raw_token, now=None):
    """Return the AuthToken row for a good token, or None for anything else.

    The row comes with its user (and the user's shop) already loaded.
    """
    if not isinstance(raw_token, str) or not _TOKEN_PATTERN.fullmatch(raw_token):
        return None

    token = (
        AuthToken.objects.select_related("user__business")
        .filter(token_hash=_fingerprint(raw_token))
        .first()
    )
    if token is None:
        return None

    now = now or timezone.now()
    if token.revoked_at is not None or now >= token.expires_at:
        return None
    if not _may_hold_token(token.user):
        return None
    return token


@transaction.atomic
def revoke_token(token, now=None):
    """Cancel a token. Returns True if it was cancelled now, False if not.

    Cancelling twice is safe and keeps the first time.
    """
    if token is None or token.pk is None:
        return False
    row = AuthToken.objects.select_for_update().filter(pk=token.pk).first()
    if row is None or row.revoked_at is not None:
        return False
    row.revoked_at = now or timezone.now()
    row.save(update_fields=["revoked_at", "updated_at"])
    return True