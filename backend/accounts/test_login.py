"""The complete login (piece 2c-2b)."""
import json
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts import login_service
from accounts.login_service import (
    ACCESS_FULL,
    ACCESS_SETUP,
    InvalidLoginDevice,
    LoginDeviceNotAllowed,
    LoginLocked,
    LoginRefused,
    login,
)
from accounts.models import AuthToken, Business, Device, User
from accounts.tokens import TOKEN_LIFETIME, TokenNotAllowed, check_token
from audit.models import AuditEntry
from core.ids import new_uuid7

PASSWORD = "a-long-correct-password"
OWNER_PHONE = "0712 345 678"
MANAGER_PHONE = "0713 345 678"


class AccessNamesTests(SimpleTestCase):
    """No database is used."""

    def test_the_two_access_levels_have_fixed_names(self):
        self.assertEqual(ACCESS_FULL, "full")
        self.assertEqual(ACCESS_SETUP, "setup")


class LoginTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create_user(
            OWNER_PHONE, PASSWORD, full_name="Asha",
            business=self.shop, role="owner",
        )
        self.manager = User.objects.create_user(
            MANAGER_PHONE, PASSWORD, full_name="Juma",
            business=self.shop, role="manager",
        )

    def make_device(self, status="authorized", shop=None, registered_by=None):
        shop = shop or self.shop
        data = {
            "business": shop, "name": "Phone", "platform": "android",
            "registered_by": registered_by or self.owner, "status": status,
        }
        if status == "authorized":
            data.update(authorized_at=self.now, authorized_via="owner_approval")
        if status == "deactivated":
            data.update(deactivated_at=self.now)
        return Device.objects.create(**data)

    def attempt(self, device_id, password=PASSWORD, phone=OWNER_PHONE, **kwargs):
        kwargs.setdefault("now", self.now)
        return login("TZ", phone, password, device_id, **kwargs)

    def other_shop_device(self):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        return self.make_device("authorized", other_shop, other_owner)

    # ---- the access level follows the device ----

    def test_an_owner_on_an_authorized_device_gets_full_access(self):
        device = self.make_device("authorized")
        result = self.attempt(device.id)
        self.assertEqual(result.access, ACCESS_FULL)
        self.assertEqual(result.user.pk, self.owner.pk)
        self.assertEqual(result.device.pk, device.pk)
        self.assertEqual(result.token.device_id, device.id)
        self.assertEqual(result.token.expires_at, self.now + TOKEN_LIFETIME)

    def test_a_manager_on_an_authorized_device_gets_full_access(self):
        device = self.make_device("authorized")
        result = self.attempt(device.id, phone=MANAGER_PHONE)
        self.assertEqual(result.access, ACCESS_FULL)
        self.assertEqual(result.user.pk, self.manager.pk)

    def test_a_new_device_gets_setup_access(self):
        device_id = new_uuid7()
        result = self.attempt(device_id)
        self.assertEqual(result.access, ACCESS_SETUP)
        self.assertIsNone(result.device)
        self.assertEqual(result.token.device_id, device_id)

    def test_a_pending_device_gets_setup_access(self):
        device = self.make_device("pending")
        result = self.attempt(device.id)
        self.assertEqual(result.access, ACCESS_SETUP)
        self.assertEqual(result.device.pk, device.pk)

    def test_the_same_device_gets_full_access_after_it_is_authorized(self):
        device = self.make_device("pending")
        self.assertEqual(self.attempt(device.id).access, ACCESS_SETUP)
        Device.objects.filter(pk=device.pk).update(
            status="authorized", authorized_at=self.now,
            authorized_via="owner_approval",
        )
        self.assertEqual(self.attempt(device.id).access, ACCESS_FULL)

    def test_the_token_really_works(self):
        device = self.make_device("authorized")
        result = self.attempt(device.id)
        found = check_token(result.raw_token, now=self.now)
        self.assertEqual(found.pk, result.token.pk)

    # ---- refusals after a correct password ----

    def test_a_deactivated_device_is_refused_and_recorded(self):
        device = self.make_device("deactivated")
        with self.assertRaises(LoginDeviceNotAllowed):
            self.attempt(device.id)
        self.assertEqual(AuthToken.objects.count(), 0)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, AuditEntry.Outcome.DENIED)
        self.assertEqual(entry.new_value["cause"], "device_not_allowed")

    def test_a_device_of_another_shop_is_refused_without_naming_the_shop(self):
        foreign = self.other_shop_device()
        with self.assertRaises(LoginDeviceNotAllowed) as caught:
            self.attempt(foreign.id)
        self.assertNotIn("Other Shop", str(caught.exception))
        self.assertEqual(AuthToken.objects.count(), 0)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.business_id, self.shop.id)
        self.assertIsNone(entry.device_id)

    def test_a_pending_device_of_another_shop_is_refused_too(self):
        foreign = self.other_shop_device()
        Device.objects.filter(pk=foreign.pk).update(
            status="pending", authorized_at=None, authorized_via="",
        )
        with self.assertRaises(LoginDeviceNotAllowed):
            self.attempt(foreign.id)

    def test_an_inactive_person_is_refused_like_a_wrong_password(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        with self.assertRaises(LoginRefused):
            self.attempt(self.make_device().id)
        self.assertEqual(AuthToken.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.get().new_value["cause"], "person_inactive")

    def test_a_person_in_a_suspended_shop_is_refused(self):
        device = self.make_device()
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        with self.assertRaises(LoginRefused):
            self.attempt(device.id)
        self.assertEqual(AuthToken.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.get().new_value["cause"], "shop_inactive")

    def test_a_platform_admin_is_refused_and_recorded_without_a_shop(self):
        User.objects.create_superuser(
            "0714 345 678", password=PASSWORD, full_name="Platform Admin",
        )
        with self.assertRaises(LoginRefused):
            self.attempt(new_uuid7(), phone="0714 345 678")
        self.assertEqual(AuthToken.objects.count(), 0)
        entry = AuditEntry.objects.get()
        self.assertIsNone(entry.business)
        self.assertEqual(entry.new_value["cause"], "platform_admin")

    # ---- refusals before the device is looked at ----

    def test_a_wrong_password_gets_no_token_and_learns_nothing_about_devices(self):
        foreign = self.other_shop_device()
        with self.assertRaises(LoginRefused):
            self.attempt(foreign.id, password="wrong-password")
        self.assertEqual(AuthToken.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_an_unknown_number_gets_no_token(self):
        with self.assertRaises(LoginRefused):
            self.attempt(new_uuid7(), phone="0754 123 456")
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_a_locked_person_gets_no_token(self):
        device = self.make_device()
        for _ in range(4):
            with self.assertRaises(LoginRefused):
                self.attempt(device.id, password="wrong-password")
        with self.assertRaises(LoginLocked):
            self.attempt(device.id, password="wrong-password")
        with self.assertRaises(LoginLocked):
            self.attempt(device.id)
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_a_bad_device_id_is_reported_before_the_password_is_tried(self):
        for bad in [None, "not-a-uuid", str(new_uuid7()), 123]:
            with self.subTest(device=str(bad)[:12]):
                with self.assertRaises(InvalidLoginDevice):
                    self.attempt(bad, password="wrong-password")
        self.assertEqual(User.objects.get(pk=self.owner.pk).login_failures, 0)
        self.assertEqual(AuthToken.objects.count(), 0)

    # ---- the success record ----

    def test_success_writes_one_record_and_it_holds_no_secrets(self):
        device = self.make_device("authorized")
        result = self.attempt(device.id)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "auth.login")
        self.assertEqual(entry.outcome, AuditEntry.Outcome.SUCCESS)
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.business_id, self.shop.id)
        self.assertEqual(entry.device_id, device.id)
        self.assertEqual(entry.new_value, {"access": "full"})
        stored = json.dumps(AuditEntry.objects.values().get(), default=str)
        self.assertNotIn(result.raw_token, stored)
        self.assertNotIn("712345678", stored)
        self.assertNotIn(PASSWORD, stored)

    def test_a_setup_login_is_recorded_with_its_level(self):
        self.attempt(new_uuid7())
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.new_value, {"access": "setup"})
        self.assertIsNone(entry.device_id)

    def test_if_the_record_cannot_be_written_no_token_is_kept(self):
        device = self.make_device()
        with mock.patch.object(
            login_service, "record", side_effect=RuntimeError("boom")
        ):
            with self.assertRaises(RuntimeError):
                self.attempt(device.id)
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_a_person_deactivated_a_moment_ago_is_refused_and_saves_nothing(self):
        device = self.make_device()
        with mock.patch.object(
            login_service, "issue_token", side_effect=TokenNotAllowed("no")
        ):
            with self.assertRaises(LoginRefused):
                self.attempt(device.id)
        self.assertEqual(AuthToken.objects.count(), 0)
        self.assertEqual(AuditEntry.objects.count(), 0)