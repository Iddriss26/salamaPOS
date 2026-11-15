"""Identifier helpers shared by every SalamaPOS app.

Decision 5: every record gets a time-ordered UUID version 7, created on the
device or on the server. All code must call new_uuid7() and must never import
the uuid library directly, so the library can be replaced in this one file.
"""
import uuid

import uuid_utils.compat as _uuid_compat


def new_uuid7() -> uuid.UUID:
    """Return a new UUID version 7 as a standard-library uuid.UUID."""
    return _uuid_compat.uuid7()