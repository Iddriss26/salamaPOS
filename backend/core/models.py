"""Shared abstract base models for every SalamaPOS app."""
from django.db import models

from core.ids import new_uuid7


class BaseModel(models.Model):
    """Fields that every SalamaPOS table has.

    Decision 5: the primary key is a time-ordered UUID v7, so devices can
    create records offline without ID clashes.
    created_at and updated_at are set by the server, never by a device.
    """

    id = models.UUIDField(primary_key=True, default=new_uuid7, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True