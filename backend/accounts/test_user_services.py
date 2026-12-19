"""Creating a manager: the service (Phase 1.3, piece 1)."""
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from accounts.models import Business, Device, PermissionGrant, User
from accounts.password_check import MAX_PASSWORD_ATTEMPTS
from accounts.user_services import (
    InvalidUserDetails,
    OwnerPasswordLocked,
    PhoneNotAvailable,
    UserActorNotAllowed,
    WrongOwnerPassword,
    create_manager,
)
from audit.models import AuditEntry
from audit.services import AuditError
from core.phone import InvalidPhoneNumber

OWNER_PASSWORD = "a-long-correct-password"
NEW_PASSWORD = "first-password-for-juma"
OWNER_PHONE = "0712 345 678"
EXISTING_PHONE = "0713 345 678"
NEW_PHONE = "0714 345 678"


class CreateManagerTestCase(TestCase):
    def setUp(self):
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create_user(
            OWNER_PHONE, OWNER_PASSWORD, full_name="Asha",
            business=self.shop, role="owner",
        )
        self.existing = User.objects.create_user(
            EXISTING_PHONE, OWNER_PASSWORD, full_name="Existing",
            business=self.shop, role="manager",
        )
        self.device = self.make_device(self.shop, self.owner, "authorized")

    def make_device(self, shop, registered_by, status):
        data = {
            "business": shop, "name": "Phone", "platform": "android",
            "registered_by": registered_by, "status": status,
        }
        if status == "authorized":
            data.update(authorized_at=self.now, authorized_via="owner_approval")
        return Device.objects.create(**data)

    def create(self, **overrides):
        args = {
            "actor": self.owner, "approving_device": self.device,
            "region": "TZ", "phone": NEW_PHONE, "full_name": "Juma",
            "manager_password": NEW_PASSWORD, "owner_password": OWNER_PASSWORD,
        }
        args.update(overrides)
        return create_manager(**args)

    def user_count(self):
        return User.objects.count()

    def audit_count(self):
        return AuditEntry.objects.filter(action="user.created").count()

    def owner_failures(self):
        return User.objects.get(pk=self.owner.pk).password_check_failures


class CreateManagerSuccessTests(CreateManagerTestCase):
    def test_the_manager_is_created_in_the_owners_shop(self):
        manager = self.create()
        row = User.objects.get(pk=manager.pk)
        self.assertEqual(row.business_id, self.shop.id)
        self.assertEqual(row.role, "manager")
        self.assertEqual(row.full_name, "Juma")
        self.assertTrue(row.is_active)
        self.assertFalse(row.is_staff)
        self.assertFalse(row.is_superuser)

    def test_the_phone_is_stored_in_the_standard_form(self):
        manager = self.create(phone="0714 345 678")
        self.assertEqual(manager.phone_number, "+255714345678")

    def test_the_name_is_trimmed(self):
        manager = self.create(full_name="  Juma Ali  ")
        self.assertEqual(manager.full_name, "Juma Ali")

    def test_the_first_password_works_and_is_hashed_with_argon2(self):
        manager = self.create()
        row = User.objects.get(pk=manager.pk)
        self.assertTrue(row.check_password(NEW_PASSWORD))
        self.assertTrue(row.password.startswith("argon2"))
        self.assertNotIn(NEW_PASSWORD, row.password)

    def test_the_new_manager_has_no_permissions_and_an_unverified_phone(self):
        manager = self.create()
        self.assertFalse(PermissionGrant.objects.filter(user=manager).exists())
        self.assertIsNone(User.objects.get(pk=manager.pk).phone_verified_at)

    def test_one_audit_record_names_the_owner_the_phone_and_the_new_person(self):
        manager = self.create()
        entry = AuditEntry.objects.get(action="user.created")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.device_id, self.device.id)
        self.assertEqual(entry.business_id, self.shop.id)
        self.assertEqual(entry.target_type, "user")
        self.assertEqual(entry.target_id, manager.id)
        self.assertEqual(entry.new_value, {"role": "manager"})

    def test_no_phone_number_or_password_reaches_the_audit_trail(self):
        self.create()
        for entry in AuditEntry.objects.all():
            text = f"{entry.new_value} {entry.previous_value} {entry.reason}"
            for secret in (NEW_PASSWORD, OWNER_PASSWORD, "714345678", "0714"):
                self.assertNotIn(secret, text)

    def test_a_right_owner_password_clears_the_owners_wrong_tries(self):
        with self.assertRaises(WrongOwnerPassword):
            self.create(owner_password="wrong-password")
        self.assertEqual(self.owner_failures(), 1)
        self.create()
        self.assertEqual(self.owner_failures(), 0)

    def test_two_managers_can_be_created(self):
        self.create()
        self.create(phone="0715 345 678", full_name="Neema")
        self.assertEqual(User.objects.filter(role="manager").count(), 3)


class CreateManagerRefusalTests(CreateManagerTestCase):
    def assert_nothing_created(self, users_before, audits_before):
        self.assertEqual(self.user_count(), users_before)
        self.assertEqual(self.audit_count(), audits_before)

    def test_a_manager_may_not_create_a_manager(self):
        before = (self.user_count(), self.audit_count())
        with self.assertRaises(UserActorNotAllowed):
            self.create(actor=self.existing)
        self.assert_nothing_created(*before)

    def test_a_manager_with_every_grantable_permission_still_may_not(self):
        from accounts.permissions import GRANTABLE_NAMES
        for name in GRANTABLE_NAMES:
            PermissionGrant.objects.create(
                user=self.existing, permission=name, granted_by=self.owner
            )
        with self.assertRaises(UserActorNotAllowed):
            self.create(actor=self.existing)

    def test_nobody_or_something_that_is_not_a_user_is_refused(self):
        for actor in (None, "owner", object()):
            with self.subTest(actor=actor):
                with self.assertRaises(UserActorNotAllowed):
                    self.create(actor=actor)

    def test_a_deactivated_owner_is_refused(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        owner = User.objects.get(pk=self.owner.pk)
        with self.assertRaises(UserActorNotAllowed):
            self.create(actor=owner)

    def test_an_owner_of_a_suspended_shop_is_refused(self):
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        owner = User.objects.get(pk=self.owner.pk)
        with self.assertRaises(UserActorNotAllowed):
            self.create(actor=owner)

    def test_a_platform_admin_is_refused(self):
        admin = User.objects.create_superuser(
            "0716 345 678", OWNER_PASSWORD, full_name="Admin"
        )
        with self.assertRaises(UserActorNotAllowed):
            self.create(actor=admin)

    def test_a_device_that_is_not_authorized_is_refused(self):
        pending = self.make_device(self.shop, self.owner, "pending")
        for device in (pending, None, "device"):
            with self.subTest(device=device):
                with self.assertRaises(UserActorNotAllowed):
                    self.create(approving_device=device)

    def test_a_device_of_another_shop_is_refused(self):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create_user(
            "0717 345 678", OWNER_PASSWORD, full_name="Other",
            business=other_shop, role="owner",
        )
        foreign = self.make_device(other_shop, other_owner, "authorized")
        with self.assertRaises(UserActorNotAllowed):
            self.create(approving_device=foreign)

    def test_a_refusal_before_the_password_check_counts_no_wrong_try(self):
        with self.assertRaises(UserActorNotAllowed):
            self.create(actor=self.existing, owner_password="wrong")
        self.assertEqual(self.owner_failures(), 0)
        self.assertEqual(
            User.objects.get(pk=self.existing.pk).password_check_failures, 0
        )


class CreateManagerDetailsTests(CreateManagerTestCase):
    def test_a_bad_phone_number_is_refused_and_counts_no_wrong_try(self):
        for phone in ("", "abc", "12345", "+255714345678", "0114 345 678"):
            with self.subTest(phone=phone):
                with self.assertRaises(InvalidPhoneNumber):
                    self.create(phone=phone)
        self.assertEqual(self.owner_failures(), 0)
        self.assertEqual(self.user_count(), 2)

    def test_a_country_that_is_not_open_is_refused(self):
        with self.assertRaises(InvalidPhoneNumber):
            self.create(region="KE")

    def test_a_bad_name_is_refused_and_counts_no_wrong_try(self):
        for name in ("", "   ", "x" * 151, None, 5):
            with self.subTest(name=name):
                with self.assertRaises(InvalidUserDetails):
                    self.create(full_name=name)
        self.assertEqual(self.owner_failures(), 0)
        self.assertEqual(self.user_count(), 2)

    def test_a_name_of_exactly_150_characters_is_accepted(self):
        manager = self.create(full_name="x" * 150)
        self.assertEqual(len(manager.full_name), 150)

    def test_a_weak_first_password_is_refused_and_counts_no_wrong_try(self):
        for password in ("short1", "1234567890", "password", "", None, 5, "x" * 1025):
            with self.subTest(password=password):
                with self.assertRaises(InvalidUserDetails):
                    self.create(manager_password=password)
        self.assertEqual(self.owner_failures(), 0)
        self.assertEqual(self.user_count(), 2)
        self.assertEqual(self.audit_count(), 0)

    def test_the_weak_password_message_does_not_contain_the_password(self):
        try:
            self.create(manager_password="12345678")
        except InvalidUserDetails as error:
            self.assertNotIn("12345678", str(error))
            self.assertIn("too common", str(error).lower())


class CreateManagerPasswordTests(CreateManagerTestCase):
    def test_a_wrong_owner_password_creates_nothing_and_is_counted(self):
        with self.assertRaises(WrongOwnerPassword):
            self.create(owner_password="wrong-password")
        self.assertEqual(self.user_count(), 2)
        self.assertEqual(self.audit_count(), 0)
        self.assertEqual(self.owner_failures(), 1)

    def test_an_owner_password_that_is_not_text_counts_as_wrong(self):
        for password in (None, 5, ""):
            with self.subTest(password=password):
                with self.assertRaises(WrongOwnerPassword):
                    self.create(owner_password=password)
        self.assertEqual(self.user_count(), 2)

    def test_too_many_wrong_passwords_lock_the_owner_out(self):
        for _ in range(MAX_PASSWORD_ATTEMPTS):
            with self.assertRaises(WrongOwnerPassword):
                self.create(owner_password="wrong-password")
        with self.assertRaises(OwnerPasswordLocked) as caught:
            self.create()  # even the right password is refused now
        self.assertGreater(caught.exception.locked_until, timezone.now())
        self.assertEqual(self.user_count(), 2)

    def test_the_owners_own_password_check_is_separate_from_login(self):
        for _ in range(MAX_PASSWORD_ATTEMPTS):
            with self.assertRaises(WrongOwnerPassword):
                self.create(owner_password="wrong-password")
        row = User.objects.get(pk=self.owner.pk)
        self.assertEqual(row.login_failures, 0)
        self.assertIsNone(row.login_locked_until)


class CreateManagerPhoneTests(CreateManagerTestCase):
    def test_a_phone_that_already_belongs_to_someone_is_refused(self):
        with self.assertRaises(PhoneNotAvailable):
            self.create(phone=EXISTING_PHONE)
        self.assertEqual(self.user_count(), 2)
        self.assertEqual(self.audit_count(), 0)

    def test_the_same_number_typed_another_way_is_also_refused(self):
        with self.assertRaises(PhoneNotAvailable):
            self.create(phone="0713345678")

    def test_a_phone_that_belongs_to_another_shop_is_refused_the_same_way(self):
        other_shop = Business.objects.create(name="Other Shop")
        User.objects.create_user(
            "0718 345 678", OWNER_PASSWORD, full_name="Other",
            business=other_shop, role="owner",
        )
        with self.assertRaises(PhoneNotAvailable) as caught:
            self.create(phone="0718 345 678")
        self.assertNotIn("Other", str(caught.exception))

    def test_a_taken_number_is_only_reported_after_the_owner_password_is_right(self):
        with self.assertRaises(WrongOwnerPassword):
            self.create(phone=EXISTING_PHONE, owner_password="wrong-password")

    def test_the_phone_of_a_deactivated_user_is_still_taken(self):
        User.objects.filter(pk=self.existing.pk).update(is_active=False)
        with self.assertRaises(PhoneNotAvailable):
            self.create(phone=EXISTING_PHONE)


class CreateManagerAtomicTests(CreateManagerTestCase):
    def test_if_the_audit_record_fails_no_manager_is_created(self):
        with mock.patch(
            "accounts.user_services.record", side_effect=AuditError("boom")
        ):
            with self.assertRaises(AuditError):
                self.create()
        self.assertEqual(self.user_count(), 2)
        self.assertFalse(User.objects.filter(phone_number="+255714345678").exists())