"""The audit trail: one row for every important action.

Records are created once and never changed or deleted. The model refuses
changes in code; a database trigger (added in a later step) refuses them even
for direct SQL. Writing records goes through audit/services.py only.
"""
from django.conf import settings
from django.db import models
from django.db.models import Q

from audit.actions import get_action
from core.models import BaseModel


class AuditRecordImmutable(Exception):
    """An attempt to change or delete an audit record."""


class AuditQuerySet(models.QuerySet):
    """Refuses bulk changes and bulk deletes."""

    def update(self, **kwargs):
        raise AuditRecordImmutable("Audit records can never be changed.")

    def bulk_update(self, objs, fields, batch_size=None):
        raise AuditRecordImmutable("Audit records can never be changed.")

    def delete(self):
        raise AuditRecordImmutable("Audit records can never be deleted.")


class AuditEntry(BaseModel):
    """One audit record.

    created_at (from BaseModel) is the server time and is set only by the
    server. created_at_device is the device's own clock, when known.
    actor_name is a copy of the person's name at that moment, so the record
    stays readable even if the name changes later. An empty actor means the
    system (or an unknown person, for a failed login).
    """

    class Outcome(models.TextChoices):
        SUCCESS = "success", "Success"
        DENIED = "denied", "Denied"

    business = models.ForeignKey(
        "accounts.Business", null=True, blank=True,
        on_delete=models.PROTECT, related_name="audit_entries",
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.PROTECT, related_name="audit_entries",
    )
    actor_name = models.CharField(max_length=150)
    device = models.ForeignKey(
        "accounts.Device", null=True, blank=True,
        on_delete=models.PROTECT, related_name="audit_entries",
    )
    action = models.CharField(max_length=64)
    target_type = models.CharField(max_length=64, blank=True, default="")
    target_id = models.UUIDField(null=True, blank=True)
    previous_value = models.JSONField(null=True, blank=True)
    new_value = models.JSONField(null=True, blank=True)
    reason = models.TextField(blank=True, default="")
    outcome = models.CharField(
        max_length=10, choices=Outcome.choices, default=Outcome.SUCCESS
    )
    created_at_device = models.DateTimeField(null=True, blank=True)

    objects = AuditQuerySet.as_manager()

    class Meta:
        verbose_name_plural = "audit entries"
        constraints = [
            models.CheckConstraint(
                condition=Q(outcome__in=["success", "denied"]),
                name="audit_outcome_is_valid",
            ),
        ]
        indexes = [
            models.Index(fields=["business", "created_at"], name="audit_business_time_idx"),
        ]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditRecordImmutable("Audit records can never be changed.")
        get_action(self.action)  # raises UnknownAuditAction for a bad name
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditRecordImmutable("Audit records can never be deleted.")

    def __str__(self):
        return f"{self.action} by {self.actor_name}"