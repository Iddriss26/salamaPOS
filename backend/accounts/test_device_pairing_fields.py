"""The pairing-code fields on Device: rules the database itself enforces."""
from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.models import Business, Device, User


class DevicePairingDefinitionTests(SimpleTestCase):
    """No database is used in these two tests."""

    def test_there_are_now_seven_rules_including_the_two_new_ones(self):
        names = {constraint.name for constraint in Device._meta.constraints}
        self.assertEqual(len(names), 7)
        self.assertTrue(
            {"device_pairing_code_has_expiry", "device_pairing_code_only_when_pending"}
            <= names
        )

    def test_the_code_fingerprint_fits_a_sha256_hex_string(self):
        self.assertEqual(Device._meta.get_field("pairing_code_hash").max_length, 64)


class DevicePairingRulesTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create(
            phone_number="+255700000001", full_name="Owner",
            business=self.shop, role="owner",
        )

    def make_device(self, **fields):
        data = {
            "business": self.shop,
            "name": "New phone",
            "platform": "android",
            "registered_by": self.owner,
        }
        data.update(fields)
        return Device.objects.create(**data)

    def test_a_new_device_has_no_pairing_code(self):
        saved = Device.objects.get(pk=self.make_device().pk)
        self.assertEqual(saved.pairing_code_hash, "")
        self.assertIsNone(saved.pairing_code_expires_at)
        self.assertEqual(saved.pairing_attempts, 0)

    def test_a_code_fingerprint_without_an_expiry_is_blocked(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(pairing_code_hash="a" * 64)

    def test_a_pending_device_can_hold_a_code_with_an_expiry(self):
        device = self.make_device(
            pairing_code_hash="a" * 64,
            pairing_code_expires_at=timezone.now(),
            pairing_attempts=2,
        )
        saved = Device.objects.get(pk=device.pk)
        self.assertEqual(saved.pairing_code_hash, "a" * 64)
        self.assertEqual(saved.pairing_attempts, 2)

    def test_an_authorized_device_cannot_hold_a_code(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(
                status="authorized", authorized_at=timezone.now(),
                authorized_via="owner_approval", authorized_by=self.owner,
                pairing_code_hash="a" * 64, pairing_code_expires_at=timezone.now(),
            )

    def test_a_deactivated_device_cannot_hold_a_code(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(
                status="deactivated", deactivated_at=timezone.now(),
                deactivated_by=self.owner,
                pairing_code_hash="a" * 64, pairing_code_expires_at=timezone.now(),
            )

    def test_an_authorized_device_with_no_code_is_allowed(self):
        device = self.make_device(
            status="authorized", authorized_at=timezone.now(),
            authorized_via="owner_approval", authorized_by=self.owner,
        )
        self.assertEqual(Device.objects.get(pk=device.pk).pairing_code_hash, "")

    def test_the_attempt_counter_cannot_be_negative(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(pairing_attempts=-1)