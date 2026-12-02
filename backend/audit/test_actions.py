from django.test import SimpleTestCase

from audit.actions import (
    ACTIONS,
    LOG_DENIED_NAMES,
    REASON_REQUIRED_NAMES,
    UnknownAuditAction,
    get_action,
    is_known_action,
)
from audit.models import AuditEntry, AuditRecordImmutable


class AuditActionRegistryTests(SimpleTestCase):
    """Pure logic tests: no database is used."""

    def test_there_are_17_actions(self):
        self.assertEqual(len(ACTIONS), 17)

    def test_names_are_unique_and_written_as_area_dot_action(self):
        names = [action.name for action in ACTIONS]
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            with self.subTest(name=name):
                self.assertRegex(name, r"^[a-z_]+\.[a-z_]+$")

    def test_every_action_has_a_description(self):
        for action in ACTIONS:
            with self.subTest(name=action.name):
                self.assertTrue(action.description.strip())

    def test_a_reason_is_required_for_exactly_the_sensitive_actions(self):
        self.assertEqual(
            REASON_REQUIRED_NAMES,
            {
                "device.rejected", "device.reactivated",
                "device.recovered_by_platform_admin",
                "user.deactivated", "user.reactivated",
                "business.suspended", "business.reactivated",
            },
        )

    def test_deactivating_a_device_does_not_require_a_reason(self):
        self.assertNotIn("device.deactivated", REASON_REQUIRED_NAMES)
        self.assertIn("device.deactivated", LOG_DENIED_NAMES)
        self.assertEqual(len(REASON_REQUIRED_NAMES), 7)

    def test_denied_attempts_are_logged_only_for_the_sensitive_actions(self):
        self.assertEqual(
            LOG_DENIED_NAMES,
            {
                "permission.granted", "permission.revoked", "permission.preset_applied",
                "device.authorized", "device.rejected", "device.deactivated",
                "device.reactivated", "device.recovered_by_platform_admin",
                "auth.login",
            },
        )
        self.assertNotIn("auth.logout", LOG_DENIED_NAMES)

    def test_known_and_unknown_names(self):
        self.assertTrue(is_known_action("permission.granted"))
        self.assertFalse(is_known_action("permission.grantd"))
        self.assertFalse(is_known_action(""))

    def test_an_unknown_name_raises_instead_of_guessing(self):
        with self.assertRaises(UnknownAuditAction):
            get_action("permission.grantd")


class AuditEntryDefinitionTests(SimpleTestCase):
    """No database is used: these are all refused before any query."""

    def test_an_unknown_action_is_refused_before_saving(self):
        with self.assertRaises(UnknownAuditAction):
            AuditEntry(action="permission.grantd", actor_name="Test").save()

    def test_updating_through_a_queryset_is_refused(self):
        with self.assertRaises(AuditRecordImmutable):
            AuditEntry.objects.update(reason="changed")
        with self.assertRaises(AuditRecordImmutable):
            AuditEntry.objects.filter(action="auth.login").update(reason="changed")

    def test_deleting_through_a_queryset_is_refused(self):
        with self.assertRaises(AuditRecordImmutable):
            AuditEntry.objects.all().delete()

    def test_bulk_updating_is_refused(self):
        with self.assertRaises(AuditRecordImmutable):
            AuditEntry.objects.bulk_update([], ["reason"])

    def test_the_outcome_choices_are_success_and_denied(self):
        self.assertEqual(AuditEntry.Outcome.values, ["success", "denied"])

    def test_the_rules_and_the_index_exist(self):
        self.assertEqual(
            {constraint.name for constraint in AuditEntry._meta.constraints},
            {"audit_outcome_is_valid"},
        )
        self.assertEqual(
            {index.name for index in AuditEntry._meta.indexes},
            {"audit_business_time_idx"},
        )