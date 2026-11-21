"""The Device table: rules the database itself enforces."""
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.models import Business, Device, User
from core.ids import new_uuid7


class DeviceDefinitionTests(SimpleTestCase):
    """No database is used in these two tests."""

    def test_the_rules_exist(self):
        names = {constraint.name for constraint in Device._meta.constraints}
        self.assertEqual(
            names,
            {
                "device_status_is_valid",
                "device_pending_has_no_authorization",
                "device_authorized_has_proof",
                "device_deactivated_has_time",
                "one_first_device_per_business",
                "device_pairing_code_has_expiry",
                "device_pairing_code_only_when_pending",
            },
        )

    def test_the_choices_match_the_approved_design(self):
        self.assertEqual(
            [value for value, _ in Device.Status.choices],
            ["pending", "authorized", "deactivated"],
        )
        self.assertEqual(
            [value for value, _ in Device.Platform.choices],
            ["android", "windows", "web"],
        )
        self.assertEqual(
            [value for value, _ in Device.AuthorizedVia.choices],
            ["first_device", "owner_approval", "platform_admin"],
        )


class DeviceRulesTests(TestCase):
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
        self.other_shop = Business.objects.create(name="Other Shop")
        self.other_owner = User.objects.create(
            phone_number="+255700000003", full_name="Other Owner",
            business=self.other_shop, role="owner",
        )

    def make_device(self, **fields):
        data = {
            "business": self.shop,
            "name": "Cashier computer",
            "platform": "windows",
            "registered_by": self.owner,
        }
        data.update(fields)
        return Device.objects.create(**data)

    def authorized(self, via, **fields):
        return self.make_device(
            status="authorized", authorized_at=timezone.now(),
            authorized_via=via, **fields,
        )

    def test_a_new_device_is_pending_and_gets_a_uuid_v7_id(self):
        device = self.make_device()
        saved = Device.objects.get(pk=device.pk)
        self.assertEqual(saved.status, "pending")
        self.assertEqual(saved.id.version, 7)
        self.assertIsNone(saved.authorized_at)
        self.assertEqual(saved.authorized_via, "")

    def test_the_app_can_choose_the_device_id(self):
        chosen = new_uuid7()
        self.make_device(id=chosen)
        self.assertEqual(Device.objects.get(pk=chosen).pk, chosen)

    def test_a_device_id_cannot_be_registered_twice_even_for_another_shop(self):
        first = self.make_device()
        with self.assertRaises(IntegrityError), transaction.atomic():
            Device.objects.create(
                id=first.id, business=self.other_shop, name="Copy",
                platform="android", registered_by=self.other_owner,
            )

    def test_an_invalid_status_is_blocked(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(status="lost")

    def test_a_pending_device_cannot_carry_authorization_data(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(status="pending", authorized_at=timezone.now())
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(status="pending", authorized_via="owner_approval")

    def test_an_authorized_device_needs_a_time_and_a_method(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(status="authorized", authorized_via="first_device")
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(status="authorized", authorized_at=timezone.now())

    def test_an_authorized_device_with_a_time_and_a_method_is_allowed(self):
        device = self.authorized("owner_approval", authorized_by=self.owner)
        saved = Device.objects.get(pk=device.pk)
        self.assertEqual(saved.status, "authorized")
        self.assertEqual(saved.authorized_by, self.owner)

    def test_a_deactivated_device_needs_a_deactivation_time(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_device(status="deactivated")

    def test_a_pending_device_can_be_rejected_without_ever_being_authorized(self):
        device = self.make_device(
            status="deactivated", deactivated_at=timezone.now(),
            deactivated_by=self.owner,
        )
        self.assertEqual(Device.objects.get(pk=device.pk).status, "deactivated")

    def test_the_automatic_first_device_needs_no_authorizing_user(self):
        device = self.authorized("first_device")
        saved = Device.objects.get(pk=device.pk)
        self.assertIsNone(saved.authorized_by)
        self.assertEqual(saved.authorized_via, "first_device")

    def test_a_shop_can_have_only_one_automatically_authorized_first_device(self):
        self.authorized("first_device")
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.authorized("first_device", name="Second computer")

    def test_each_shop_can_have_its_own_first_device(self):
        self.authorized("first_device")
        self.authorized(
            "first_device", business=self.other_shop, registered_by=self.other_owner
        )
        self.assertEqual(Device.objects.filter(authorized_via="first_device").count(), 2)

    def test_many_devices_can_be_approved_by_the_owner_in_one_shop(self):
        self.authorized("owner_approval", authorized_by=self.owner)
        self.authorized("owner_approval", authorized_by=self.owner, name="Phone")
        self.assertEqual(self.shop.devices.count(), 2)

    def test_a_deactivated_first_device_still_holds_the_first_device_slot(self):
        self.make_device(
            status="deactivated", authorized_at=timezone.now(),
            authorized_via="first_device", deactivated_at=timezone.now(),
            deactivated_by=self.owner,
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.authorized("first_device", name="Replacement")

    def test_a_user_who_registered_a_device_cannot_be_deleted(self):
        self.make_device(registered_by=self.juma)
        with self.assertRaises(ProtectedError):
            self.juma.delete()
        self.assertTrue(User.objects.filter(pk=self.juma.pk).exists())

    def test_last_seen_is_empty_until_the_device_contacts_the_server(self):
        device = self.make_device()
        self.assertIsNone(Device.objects.get(pk=device.pk).last_seen_at)