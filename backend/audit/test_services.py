"""The audit writing service, rule by rule."""
from django.db import transaction
from django.test import TestCase
from django.utils import timezone

from accounts.models import Business, Device, User
from audit.actions import UnknownAuditAction
from audit.models import AuditEntry
from audit.services import (
    DeniedNotLogged,
    InconsistentAuditRecord,
    InvalidAuditValue,
    ReasonRequired,
    SecretInAuditValue,
    record,
    record_denied,
)


class AuditServiceTests(TestCase):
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
        self.admin = User.objects.create(
            phone_number="+255700000009", full_name="Platform Admin",
            is_staff=True, is_superuser=True,
        )
        self.device = Device.objects.create(
            business=self.shop, name="Cashier computer", platform="windows",
            registered_by=self.owner,
        )
        self.other_device = Device.objects.create(
            business=self.other_shop, name="Other phone", platform="android",
            registered_by=self.other_owner,
        )

    def test_a_success_record_copies_the_actor_and_defaults_the_shop(self):
        entry = record(
            action="permission.granted", actor=self.owner,
            target_type="user", target_id=self.juma.id,
            new_value={"permission": "sales.create"},
        )
        saved = AuditEntry.objects.get(pk=entry.pk)
        self.assertEqual(saved.business, self.shop)
        self.assertEqual(saved.actor, self.owner)
        self.assertEqual(saved.actor_name, "Owner")
        self.assertEqual(saved.outcome, "success")
        self.assertEqual(saved.id.version, 7)
        self.assertIsNotNone(saved.created_at)
        self.assertEqual(saved.reason, "")

    def test_the_actor_name_is_a_copy_that_survives_a_rename(self):
        entry = record(action="permission.granted", actor=self.owner)
        User.objects.filter(pk=self.owner.pk).update(full_name="Renamed Owner")
        entry.refresh_from_db()
        self.assertEqual(entry.actor_name, "Owner")

    def test_a_record_without_an_actor_needs_a_name(self):
        for name in (None, "", "   "):
            with self.subTest(name=name):
                with self.assertRaises(InconsistentAuditRecord):
                    record(action="auth.password_reset", actor_name=name, business=self.shop)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_record_can_be_made_for_the_system(self):
        entry = record(
            action="auth.password_reset", actor_name="System", business=self.shop
        )
        self.assertIsNone(entry.actor)
        self.assertEqual(entry.actor_name, "System")

    def test_an_unknown_action_is_refused_and_nothing_is_written(self):
        with self.assertRaises(UnknownAuditAction):
            record(action="permission.grantd", actor=self.owner)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_reason_is_required_for_sensitive_actions(self):
        for reason in (None, "", "   "):
            with self.subTest(reason=reason):
                with self.assertRaises(ReasonRequired):
                    record(
                        action="device.deactivated", actor=self.owner,
                        device=self.device, reason=reason,
                    )
        self.assertEqual(AuditEntry.objects.count(), 0)
        entry = record(
            action="device.deactivated", actor=self.owner,
            device=self.device, reason="Phone was lost",
        )
        self.assertEqual(entry.reason, "Phone was lost")

    def test_a_reason_is_trimmed(self):
        entry = record(
            action="device.deactivated", actor=self.owner,
            device=self.device, reason="  Phone was lost  ",
        )
        self.assertEqual(entry.reason, "Phone was lost")

    def test_a_reason_is_not_needed_for_a_denied_attempt(self):
        entry = record_denied(
            action="device.deactivated", actor=self.juma, device=self.device
        )
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.reason, "")

    def test_denied_attempts_are_recorded_for_sensitive_actions(self):
        entry = record_denied(
            action="permission.granted", actor=self.juma,
            target_type="user", target_id=self.neema.id,
        )
        saved = AuditEntry.objects.get(pk=entry.pk)
        self.assertEqual(saved.outcome, "denied")
        self.assertEqual(saved.actor, self.juma)
        self.assertEqual(saved.business, self.shop)

    def test_denied_attempts_are_refused_for_other_actions(self):
        for action in ("device.registered", "auth.logout", "user.created"):
            with self.subTest(action=action):
                with self.assertRaises(DeniedNotLogged):
                    record_denied(action=action, actor=self.juma)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_failed_login_by_an_unknown_person_can_be_recorded(self):
        entry = record_denied(action="auth.login", actor_name="Unknown")
        self.assertIsNone(entry.actor)
        self.assertIsNone(entry.business)
        self.assertEqual(entry.actor_name, "Unknown")
        self.assertEqual(entry.outcome, "denied")

    def test_secret_looking_keys_are_refused(self):
        keys = [
            "password", "new_password", "passwordHash", "token", "secret", "otp",
            "pin", "phone", "phone_number", "phoneNumber", "authorization",
            "cookie", "code", "key",
        ]
        for key in keys:
            with self.subTest(key=key):
                with self.assertRaises(SecretInAuditValue):
                    record(
                        action="permission.granted", actor=self.owner,
                        new_value={key: "x"},
                    )
        with self.assertRaises(SecretInAuditValue):
            record(
                action="permission.granted", actor=self.owner,
                new_value={"user": {"otp": "1"}},
            )
        with self.assertRaises(SecretInAuditValue):
            record(
                action="permission.granted", actor=self.owner,
                new_value={"items": [{"token": "x"}]},
            )
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_secret_keys_are_refused_in_the_previous_value_too(self):
        with self.assertRaises(SecretInAuditValue):
            record(
                action="permission.granted", actor=self.owner,
                previous_value={"password": "x"},
            )

    def test_harmless_values_are_accepted(self):
        entry = record(
            action="permission.granted", actor=self.owner,
            previous_value=None,
            new_value={
                "status": "authorized", "permission": "sales.create",
                "role": "manager", "shipping": "yes", "count": 3,
                "nested": {"name": "Cashier"},
            },
        )
        self.assertEqual(entry.new_value["permission"], "sales.create")

    def test_values_must_be_dictionaries(self):
        for value in (["a"], "text", 5):
            with self.subTest(value=value):
                with self.assertRaises(InvalidAuditValue):
                    record(
                        action="permission.granted", actor=self.owner,
                        new_value=value,
                    )

    def test_an_actor_from_another_shop_is_refused(self):
        with self.assertRaises(InconsistentAuditRecord):
            record(
                action="permission.granted", actor=self.other_owner,
                business=self.shop,
            )
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_device_from_another_shop_is_refused(self):
        with self.assertRaises(InconsistentAuditRecord):
            record(
                action="device.registered", actor=self.owner,
                device=self.other_device,
            )
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_platform_admin_can_record_an_action_on_a_shop(self):
        entry = record(
            action="business.suspended", actor=self.admin,
            business=self.shop, reason="Suspected fraud",
        )
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.actor_name, "Platform Admin")

    def test_a_platform_admin_record_may_have_no_shop(self):
        entry = record_denied(action="auth.login", actor=self.admin)
        self.assertIsNone(entry.business)
        self.assertEqual(entry.actor, self.admin)

    def test_the_shop_is_taken_from_the_device_when_nothing_else_names_it(self):
        entry = record(
            action="device.registered", actor_name="System", device=self.device
        )
        self.assertEqual(entry.business, self.shop)

    def test_target_values_and_device_time_are_stored(self):
        when = timezone.now()
        entry = record(
            action="device.authorized", actor=self.owner, device=self.device,
            target_type="device", target_id=self.device.id,
            previous_value={"status": "pending"},
            new_value={"status": "authorized"},
            created_at_device=when,
        )
        saved = AuditEntry.objects.get(pk=entry.pk)
        self.assertEqual(saved.target_type, "device")
        self.assertEqual(saved.target_id, self.device.id)
        self.assertEqual(saved.previous_value, {"status": "pending"})
        self.assertEqual(saved.new_value, {"status": "authorized"})
        self.assertEqual(saved.device, self.device)
        self.assertEqual(saved.created_at_device, when)

    def test_a_record_rolls_back_with_the_action_that_failed(self):
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                record(action="permission.granted", actor=self.owner)
                raise RuntimeError("the action failed")
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_denied_record_written_after_the_failure_survives(self):
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                raise RuntimeError("the action was refused")
        record_denied(action="permission.granted", actor=self.juma)
        self.assertEqual(AuditEntry.objects.count(), 1)
        self.assertEqual(AuditEntry.objects.get().outcome, "denied")