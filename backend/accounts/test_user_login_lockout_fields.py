"""The login lockout fields on User (piece 2c-1)."""
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.models import Business, User


class UserLoginLockoutFieldDefinitionTests(SimpleTestCase):
    """No database is used."""

    def test_the_fields_exist_with_safe_defaults(self):
        failures = User._meta.get_field("login_failures")
        locked_until = User._meta.get_field("login_locked_until")
        self.assertEqual(failures.default, 0)
        self.assertTrue(locked_until.null)


class UserLoginLockoutFieldRulesTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.shop = Business.objects.create(name="Shop")

    def make_user(self, phone, **fields):
        data = {
            "phone_number": phone, "full_name": "Test Person",
            "business": self.shop, "role": "manager",
        }
        data.update(fields)
        return User.objects.create(**data)

    def test_a_new_user_has_no_failures_and_no_lock(self):
        saved = User.objects.get(pk=self.make_user("+255700000001").pk)
        self.assertEqual(saved.login_failures, 0)
        self.assertIsNone(saved.login_locked_until)

    def test_the_failure_counter_cannot_be_negative(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_user("+255700000002", login_failures=-1)

    def test_a_lock_time_and_a_counter_are_stored_and_read_back(self):
        until = timezone.now() + timedelta(minutes=10)
        user = self.make_user(
            "+255700000003", login_failures=5, login_locked_until=until,
        )
        saved = User.objects.get(pk=user.pk)
        self.assertEqual(saved.login_failures, 5)
        self.assertEqual(saved.login_locked_until, until)

    def test_login_and_password_recheck_counters_are_separate(self):
        user = self.make_user("+255700000004", login_failures=4)
        saved = User.objects.get(pk=user.pk)
        self.assertEqual(saved.password_check_failures, 0)
        self.assertIsNone(saved.password_check_locked_until)