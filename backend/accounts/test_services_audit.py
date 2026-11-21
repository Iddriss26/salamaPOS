"""The permission service writes the audit trail (and refusals too)."""
from unittest import mock

from django.test import TestCase

from accounts.models import Business, Device, PermissionGrant, User
from accounts.permissions import OWNER_ONLY_NAMES, STARTER_PRESET
from accounts.services import (
    ActorNotAllowed,
    InvalidTarget,
    NotGrantable,
    apply_starter_preset,
    grant_permission,
    revoke_permission,
)
from audit.models import AuditEntry
from audit.services import InconsistentAuditRecord


class PermissionServiceAuditTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create(
            phone_number="+255700000001", full_name="Owner",
            business=self.shop, role="owner",
        )
        self.juma = User.objects.create(
            phone_number="+255700000002", full_name="Juma",
            business=self.shop, role="manager",
        )
        self.neema = User.objects.create(
            phone_number="+255700000003", full_name="Neema",
            business=self.shop, role="manager",
        )
        self.other_shop = Business.objects.create(name="Other Shop")
        self.other_owner = User.objects.create(
            phone_number="+255700000004", full_name="Other Owner",
            business=self.other_shop, role="owner",
        )
        self.other_manager = User.objects.create(
            phone_number="+255700000005", full_name="Other Manager",
            business=self.other_shop, role="manager",
        )
        self.device = Device.objects.create(
            business=self.shop, name="Cashier computer", platform="windows",
            registered_by=self.owner,
        )
        self.other_device = Device.objects.create(
            business=self.other_shop, name="Other phone", platform="android",
            registered_by=self.other_owner,
        )

    def fresh(self, user):
        return User.objects.get(pk=user.pk)

    def grant(self, actor, target, name, **extra):
        return grant_permission(
            actor=self.fresh(actor), target=self.fresh(target),
            permission=name, **extra,
        )

    def test_a_grant_writes_one_success_record(self):
        self.grant(self.owner, self.juma, "sales.create")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "permission.granted")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.actor_name, "Owner")
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.target_type, "user")
        self.assertEqual(entry.target_id, self.juma.id)
        self.assertEqual(entry.new_value, {"permission": "sales.create"})

    def test_granting_twice_writes_only_one_record(self):
        self.grant(self.owner, self.juma, "sales.create")
        self.grant(self.owner, self.juma, "sales.create")
        self.assertEqual(AuditEntry.objects.count(), 1)

    def test_a_refused_grant_by_a_manager_is_logged_as_denied(self):
        with self.assertRaises(ActorNotAllowed):
            self.grant(self.juma, self.neema, "sales.create")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.action, "permission.granted")
        self.assertEqual(entry.actor, self.juma)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.target_id, self.neema.id)
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_a_refused_grant_to_another_shops_manager_is_logged_as_denied(self):
        with self.assertRaises(InvalidTarget):
            self.grant(self.owner, self.other_manager, "sales.create")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_an_attempt_to_grant_an_owner_only_permission_is_logged_as_denied(self):
        name = sorted(OWNER_ONLY_NAMES)[0]
        with self.assertRaises(NotGrantable):
            self.grant(self.owner, self.juma, name)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"permission": name})

    def test_a_refusal_with_nobody_logged_in_is_logged_as_unknown(self):
        with self.assertRaises(ActorNotAllowed):
            grant_permission(
                actor=None, target=self.fresh(self.juma), permission="sales.create"
            )
        entry = AuditEntry.objects.get()
        self.assertIsNone(entry.actor)
        self.assertEqual(entry.actor_name, "Unknown")
        self.assertEqual(entry.outcome, "denied")

    def test_an_unknown_permission_name_is_not_logged(self):
        from accounts.permissions import UnknownPermission

        with self.assertRaises(UnknownPermission):
            self.grant(self.owner, self.juma, "sales.creat")
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_failed_audit_write_undoes_the_grant(self):
        with mock.patch("accounts.services.record", side_effect=RuntimeError("audit failed")):
            with self.assertRaises(RuntimeError):
                self.grant(self.owner, self.juma, "sales.create")
        self.assertEqual(PermissionGrant.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_revoke_is_logged_but_a_revoke_of_nothing_is_not(self):
        self.grant(self.owner, self.juma, "sales.create")
        revoke_permission(
            actor=self.fresh(self.owner), target=self.fresh(self.juma),
            permission="sales.create",
        )
        revoke_permission(
            actor=self.fresh(self.owner), target=self.fresh(self.juma),
            permission="sales.create",
        )
        revoked = AuditEntry.objects.filter(action="permission.revoked")
        self.assertEqual(revoked.count(), 1)
        entry = revoked.get()
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.previous_value, {"permission": "sales.create"})
        self.assertEqual(entry.target_id, self.juma.id)

    def test_a_refused_revoke_is_logged_as_denied(self):
        self.grant(self.owner, self.neema, "sales.create")
        with self.assertRaises(ActorNotAllowed):
            revoke_permission(
                actor=self.fresh(self.juma), target=self.fresh(self.neema),
                permission="sales.create",
            )
        entry = AuditEntry.objects.get(action="permission.revoked")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.actor, self.juma)
        self.assertEqual(PermissionGrant.objects.filter(user=self.neema).count(), 1)

    def test_the_starter_preset_writes_one_record_listing_what_it_granted(self):
        apply_starter_preset(actor=self.fresh(self.owner), target=self.fresh(self.juma))
        apply_starter_preset(actor=self.fresh(self.owner), target=self.fresh(self.juma))
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "permission.preset_applied")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(len(entry.new_value["granted"]), 19)
        self.assertEqual(set(entry.new_value["granted"]), set(STARTER_PRESET))

    def test_a_refused_preset_is_logged_as_denied(self):
        with self.assertRaises(ActorNotAllowed):
            apply_starter_preset(
                actor=self.fresh(self.juma), target=self.fresh(self.neema)
            )
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "permission.preset_applied")
        self.assertEqual(entry.outcome, "denied")
        self.assertIsNone(entry.new_value)

    def test_the_device_is_recorded_when_it_is_given(self):
        self.grant(self.owner, self.juma, "sales.create", device=self.device)
        self.assertEqual(AuditEntry.objects.get().device, self.device)

    def test_a_device_from_another_shop_stops_the_grant_completely(self):
        with self.assertRaises(InconsistentAuditRecord):
            self.grant(
                self.owner, self.juma, "sales.create", device=self.other_device
            )
        self.assertEqual(PermissionGrant.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)