"""Database rules for shops and users, tested against real PostgreSQL.

These run in Django's temporary test database (see config/settings_test.py).
Each test is rolled back afterwards, so nothing is ever left behind.
"""
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import TestCase

from accounts.models import Business, User


def make_user(phone, **fields):
    """Create a user directly (skipping the phone helper) to test the database."""
    return User.objects.create(phone_number=phone, full_name="Test Person", **fields)


class OneOwnerPerBusinessTests(TestCase):
    def setUp(self):
        self.shop_a = Business.objects.create(name="Shop A")
        self.shop_b = Business.objects.create(name="Shop B")

    def test_a_second_owner_in_the_same_business_is_blocked(self):
        make_user("+255700000001", business=self.shop_a, role="owner")
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_user("+255700000002", business=self.shop_a, role="owner")

    def test_each_business_can_have_its_own_owner(self):
        make_user("+255700000001", business=self.shop_a, role="owner")
        make_user("+255700000002", business=self.shop_b, role="owner")
        self.assertEqual(User.objects.filter(role="owner").count(), 2)

    def test_a_business_can_have_many_managers(self):
        make_user("+255700000001", business=self.shop_a, role="manager")
        make_user("+255700000002", business=self.shop_a, role="manager")
        self.assertEqual(self.shop_a.users.count(), 2)


class PhoneNumberUniquenessTests(TestCase):
    def setUp(self):
        self.shop = Business.objects.create(name="Shop")

    def test_the_same_stored_number_is_blocked(self):
        make_user("+255700000001", business=self.shop, role="manager")
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_user("+255700000001", business=self.shop, role="manager")

    def test_the_same_number_typed_differently_is_blocked(self):
        User.objects.create_user(
            "0788 888 888", full_name="First", business=self.shop, role="manager"
        )
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.objects.create_user(
                "788 888 888", full_name="Copy", business=self.shop, role="manager"
            )


class RoleMatchesBusinessTests(TestCase):
    def setUp(self):
        self.shop = Business.objects.create(name="Shop")

    def test_a_manager_with_no_business_is_blocked(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_user("+255700000001", role="manager")

    def test_a_shop_user_with_no_role_is_blocked(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_user("+255700000002", business=self.shop, role="")

    def test_an_invalid_role_is_blocked(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_user("+255700000003", business=self.shop, role="boss")

    def test_a_platform_admin_has_no_business_and_no_role(self):
        admin = make_user("+255700000004", is_staff=True, is_superuser=True)
        self.assertIsNone(admin.business)
        self.assertEqual(admin.role, "")


class BusinessProtectionTests(TestCase):
    """This checks Django's own protection (PROTECT), not a database rule."""

    def test_a_business_that_still_has_users_cannot_be_deleted(self):
        shop = Business.objects.create(name="Shop")
        make_user("+255700000001", business=shop, role="owner")
        with self.assertRaises(ProtectedError):
            shop.delete()
        self.assertTrue(Business.objects.filter(pk=shop.pk).exists())

    def test_an_empty_business_can_be_deleted(self):
        shop = Business.objects.create(name="Empty shop")
        shop.delete()
        self.assertFalse(Business.objects.filter(pk=shop.pk).exists())


class UserManagerTests(TestCase):
    def setUp(self):
        self.shop = Business.objects.create(name="Shop")

    def test_create_user_stores_the_standard_form_of_the_number(self):
        user = User.objects.create_user(
            "0788 888 888", password="a-long-test-password",
            full_name="Owner", business=self.shop, role="owner",
        )
        self.assertEqual(user.phone_number, "+255788888888")

    def test_lookup_accepts_the_way_people_type_numbers(self):
        user = User.objects.create_user(
            "0788 888 888", full_name="Owner", business=self.shop, role="owner"
        )
        for typed in ("0788 888 888", "788 888 888", "0788888888"):
            with self.subTest(typed=typed):
                self.assertEqual(User.objects.get_by_natural_key(typed), user)

    def test_create_superuser_makes_a_platform_admin(self):
        admin = User.objects.create_superuser(
            "0712 345 678", password="a-long-test-password", full_name="Platform Admin"
        )
        self.assertIsNone(admin.business)
        self.assertEqual(admin.role, "")
        self.assertTrue(admin.is_staff)
        self.assertTrue(admin.is_superuser)

    def test_a_saved_password_checks_correctly_and_is_not_stored_in_plain_text(self):
        user = User.objects.create_user(
            "0788 888 888", password="a-long-test-password",
            full_name="Owner", business=self.shop, role="owner",
        )
        saved = User.objects.get(pk=user.pk)
        self.assertNotEqual(saved.password, "a-long-test-password")
        self.assertTrue(saved.check_password("a-long-test-password"))
        self.assertFalse(saved.check_password("a-wrong-password"))


class BaseModelInDatabaseTests(TestCase):
    def test_new_records_get_a_uuid_v7_id_and_server_set_times(self):
        shop = Business.objects.create(name="Shop")
        self.assertEqual(shop.id.version, 7)
        self.assertIsNotNone(shop.created_at)
        self.assertIsNotNone(shop.updated_at)

    def test_saving_again_keeps_created_at_and_does_not_move_updated_at_backwards(self):
        shop = Business.objects.create(name="Shop")
        created = shop.created_at
        first_update = shop.updated_at
        shop.name = "Shop (renamed)"
        shop.save()
        shop.refresh_from_db()
        self.assertEqual(shop.created_at, created)
        self.assertGreaterEqual(shop.updated_at, first_update)