"""Device registration, rule by rule."""
from unittest import mock

from django.contrib.auth.models import AnonymousUser
from django.test import TestCase
from django.utils import timezone

from accounts.device_services import (
    DeviceActorNotAllowed,
    DeviceIdTaken,
    FirstDeviceNotAllowed,
    InvalidDeviceDetails,
    register_device,
    register_first_device,
)
from accounts.models import Business, Device, User
from audit.models import AuditEntry
from core.ids import new_uuid7


class DeviceServiceBase(TestCase):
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
        self.admin = User.objects.create(
            phone_number="+255700000009", full_name="Platform Admin",
            is_staff=True, is_superuser=True,
        )

    def fresh(self, user):
        """Load the user again, as the API will do for every request."""
        return User.objects.get(pk=user.pk)

    def register(self, actor, **extra):
        data = {"device_id": new_uuid7(), "name": "Counter phone", "platform": "android"}
        data.update(extra)
        return register_device(actor=self.fresh(actor), **data)

    def register_first(self, actor, **extra):
        data = {"device_id": new_uuid7(), "name": "Cashier computer", "platform": "windows"}
        data.update(extra)
        return register_first_device(actor=self.fresh(actor), **data)


class RegisterDeviceTests(DeviceServiceBase):
    def test_an_active_manager_registers_a_pending_device(self):
        device_id = new_uuid7()
        device, created = self.register(self.juma, device_id=device_id)
        self.assertTrue(created)
        saved = Device.objects.get(pk=device_id)
        self.assertEqual(saved.status, "pending")
        self.assertEqual(saved.registered_by, self.juma)
        self.assertEqual(saved.business, self.shop)
        self.assertEqual(saved.platform, "android")
        self.assertEqual(saved.authorized_via, "")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.registered")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.actor, self.juma)
        self.assertEqual(entry.device, saved)
        self.assertEqual(entry.target_id, device_id)
        self.assertEqual(
            entry.new_value,
            {"name": "Counter phone", "platform": "android", "status": "pending"},
        )

    def test_the_owner_can_register_a_pending_device_too(self):
        device, created = self.register(self.owner)
        self.assertTrue(created)
        self.assertEqual(device.status, "pending")

    def test_the_name_is_trimmed(self):
        device, _ = self.register(self.juma, name="  Counter phone  ")
        self.assertEqual(Device.objects.get(pk=device.pk).name, "Counter phone")

    def test_retrying_the_same_registration_returns_the_same_device(self):
        device_id = new_uuid7()
        first, created_first = self.register(self.juma, device_id=device_id)
        second, created_second = self.register(self.owner, device_id=device_id)
        self.assertTrue(created_first)
        self.assertFalse(created_second)
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(Device.objects.count(), 1)
        self.assertEqual(AuditEntry.objects.count(), 1)

    def test_a_device_id_used_by_another_shop_is_refused(self):
        device_id = new_uuid7()
        self.register(self.other_owner, device_id=device_id)
        with self.assertRaises(DeviceIdTaken):
            self.register(self.owner, device_id=device_id)
        self.assertEqual(Device.objects.count(), 1)
        self.assertEqual(Device.objects.get().business, self.other_shop)
        self.assertEqual(AuditEntry.objects.count(), 1)

    def test_nobody_logged_in_is_refused(self):
        for actor in (None, AnonymousUser()):
            with self.subTest(actor=actor):
                with self.assertRaises(DeviceActorNotAllowed):
                    register_device(
                        actor=actor, device_id=new_uuid7(),
                        name="Phone", platform="android",
                    )
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_deactivated_user_is_refused(self):
        User.objects.filter(pk=self.juma.pk).update(is_active=False)
        with self.assertRaises(DeviceActorNotAllowed):
            self.register(self.juma)
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_user_of_a_suspended_shop_is_refused(self):
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        with self.assertRaises(DeviceActorNotAllowed):
            self.register(self.owner)
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_platform_admin_is_refused(self):
        with self.assertRaises(DeviceActorNotAllowed):
            self.register(self.admin)
        self.assertEqual(Device.objects.count(), 0)

    def test_bad_details_are_refused(self):
        bad = [
            {"name": ""},
            {"name": "   "},
            {"name": "x" * 101},
            {"platform": "ios"},
            {"platform": ""},
            {"device_id": str(new_uuid7())},
            {"device_id": None},
        ]
        for extra in bad:
            with self.subTest(extra=extra):
                with self.assertRaises(InvalidDeviceDetails):
                    self.register(self.juma, **extra)
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_failed_audit_write_undoes_the_registration(self):
        with mock.patch(
            "accounts.device_services.record", side_effect=RuntimeError("audit failed")
        ):
            with self.assertRaises(RuntimeError):
                self.register(self.juma)
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)


class RegisterFirstDeviceTests(DeviceServiceBase):
    def test_the_owner_registers_the_first_device_authorized_automatically(self):
        device, created = self.register_first(self.owner)
        self.assertTrue(created)
        saved = Device.objects.get(pk=device.pk)
        self.assertEqual(saved.status, "authorized")
        self.assertEqual(saved.authorized_via, "first_device")
        self.assertIsNone(saved.authorized_by)
        self.assertIsNotNone(saved.authorized_at)
        self.assertIsNone(saved.deactivated_at)
        self.assertEqual(saved.registered_by, self.owner)
        registered, authorized = AuditEntry.objects.order_by("id")
        self.assertEqual(registered.action, "device.registered")
        self.assertEqual(registered.actor, self.owner)
        self.assertEqual(registered.new_value["status"], "authorized")
        self.assertEqual(authorized.action, "device.authorized")
        self.assertIsNone(authorized.actor)
        self.assertEqual(authorized.actor_name, "System")
        self.assertEqual(authorized.business, self.shop)
        self.assertEqual(authorized.device, saved)
        self.assertEqual(
            authorized.new_value, {"status": "authorized", "method": "first_device"}
        )

    def test_a_manager_cannot_register_the_first_device(self):
        with self.assertRaises(DeviceActorNotAllowed):
            self.register_first(self.juma)
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_second_first_device_is_refused(self):
        self.register_first(self.owner)
        with self.assertRaises(FirstDeviceNotAllowed):
            self.register_first(self.owner)
        self.assertEqual(Device.objects.count(), 1)
        self.assertEqual(AuditEntry.objects.count(), 2)

    def test_a_shop_with_a_pending_device_gets_no_automatic_first_device(self):
        self.register(self.juma)
        with self.assertRaises(FirstDeviceNotAllowed):
            self.register_first(self.owner)
        self.assertEqual(Device.objects.get().status, "pending")

    def test_a_shop_whose_devices_are_all_deactivated_gets_no_automatic_device(self):
        now = timezone.now()
        Device.objects.create(
            business=self.shop, name="Old computer", platform="windows",
            registered_by=self.owner, status="deactivated",
            authorized_at=now, authorized_via="owner_approval",
            authorized_by=self.owner, deactivated_at=now,
            deactivated_by=self.owner,
        )
        with self.assertRaises(FirstDeviceNotAllowed):
            self.register_first(self.owner)
        self.assertEqual(Device.objects.count(), 1)

    def test_retrying_the_first_device_registration_changes_nothing(self):
        device_id = new_uuid7()
        first, created_first = self.register_first(self.owner, device_id=device_id)
        second, created_second = self.register_first(self.owner, device_id=device_id)
        self.assertTrue(created_first)
        self.assertFalse(created_second)
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(Device.objects.count(), 1)
        self.assertEqual(AuditEntry.objects.count(), 2)

    def test_an_existing_pending_device_id_is_refused_as_a_first_device(self):
        device_id = new_uuid7()
        self.register(self.juma, device_id=device_id)
        with self.assertRaises(FirstDeviceNotAllowed):
            self.register_first(self.owner, device_id=device_id)
        self.assertEqual(Device.objects.get(pk=device_id).status, "pending")

    def test_a_first_device_id_used_by_another_shop_is_refused(self):
        device_id = new_uuid7()
        self.register_first(self.other_owner, device_id=device_id)
        with self.assertRaises(DeviceIdTaken):
            self.register_first(self.owner, device_id=device_id)
        self.assertEqual(Device.objects.count(), 1)

    def test_each_shop_can_have_its_own_first_device(self):
        self.register_first(self.owner)
        self.register_first(self.other_owner)
        self.assertEqual(Device.objects.filter(authorized_via="first_device").count(), 2)

    def test_a_failed_audit_write_undoes_the_first_device(self):
        with mock.patch(
            "accounts.device_services.record", side_effect=RuntimeError("audit failed")
        ):
            with self.assertRaises(RuntimeError):
                self.register_first(self.owner)
        self.assertEqual(Device.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)