"""Re-entering the password while logged in: wrong tries, lockout and reset."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import AnonymousUser
from django.db import transaction
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.models import Business, User
from accounts.password_check import (
    LOCK_DURATION,
    MAX_PASSWORD_ATTEMPTS,
    MAX_PASSWORD_LENGTH,
    PasswordCheckLocked,
    PasswordCheckNotAllowed,
    verify_current_password,
)
from audit.models import AuditEntry
from core.ids import new_uuid7

PASSWORD = "a-long-test-password"
WRONG = "a-wrong-test-password"


def make_user(phone, **fields):
    user = User(phone_number=phone, full_name="Test Person", **fields)
    user.set_password(PASSWORD)
    user.save()
    return user


class PasswordCheckConstantsTests(SimpleTestCase):
    """No database is used."""

    def test_five_wrong_tries_lock_the_check_for_fifteen_minutes(self):
        self.assertEqual(MAX_PASSWORD_ATTEMPTS, 5)
        self.assertEqual(LOCK_DURATION, timedelta(minutes=15))
        self.assertEqual(MAX_PASSWORD_LENGTH, 1024)


class PasswordCheckTests(TestCase):
    """These use the temporary test database. Users are made once per class,
    because hashing a password with Argon2 is deliberately slow."""

    @classmethod
    def setUpTestData(cls):
        cls.shop = Business.objects.create(name="Shop")
        cls.owner = make_user("+255700000001", business=cls.shop, role="owner")
        cls.juma = make_user("+255700000002", business=cls.shop, role="manager")
        cls.admin = make_user("+255700000009", is_staff=True, is_superuser=True)

    def setUp(self):
        self.now = timezone.now()

    def saved(self, user):
        return User.objects.get(pk=user.pk)

    def verify(self, user, password=PASSWORD, now=None):
        return verify_current_password(
            actor=self.saved(user), password=password, now=now or self.now
        )

    def lock(self, user):
        for _ in range(MAX_PASSWORD_ATTEMPTS):
            self.assertFalse(self.verify(user, WRONG))
        return self.now + LOCK_DURATION

    def test_the_right_password_passes_and_changes_nothing(self):
        self.assertTrue(self.verify(self.owner))
        saved = self.saved(self.owner)
        self.assertEqual(saved.password_check_failures, 0)
        self.assertIsNone(saved.password_check_locked_until)

    def test_a_wrong_password_fails_and_counts_one_attempt(self):
        self.assertFalse(self.verify(self.owner, WRONG))
        saved = self.saved(self.owner)
        self.assertEqual(saved.password_check_failures, 1)
        self.assertIsNone(saved.password_check_locked_until)

    def test_the_right_password_resets_the_counter(self):
        for _ in range(2):
            self.assertFalse(self.verify(self.owner, WRONG))
        self.assertEqual(self.saved(self.owner).password_check_failures, 2)
        self.assertTrue(self.verify(self.owner))
        self.assertEqual(self.saved(self.owner).password_check_failures, 0)

    def test_five_wrong_tries_lock_the_check_for_fifteen_minutes(self):
        locked_until = self.lock(self.owner)
        saved = self.saved(self.owner)
        self.assertEqual(saved.password_check_failures, 0)
        self.assertEqual(saved.password_check_locked_until, locked_until)

    def test_a_locked_check_refuses_even_the_right_password_without_hashing(self):
        locked_until = self.lock(self.owner)
        with mock.patch.object(User, "check_password") as check:
            with self.assertRaises(PasswordCheckLocked) as caught:
                self.verify(self.owner)
            check.assert_not_called()
        self.assertEqual(caught.exception.locked_until, locked_until)
        saved = self.saved(self.owner)
        self.assertEqual(saved.password_check_failures, 0)
        self.assertEqual(saved.password_check_locked_until, locked_until)

    def test_the_lock_ends_exactly_at_its_end_time(self):
        locked_until = self.lock(self.owner)
        with self.assertRaises(PasswordCheckLocked):
            self.verify(self.owner, now=locked_until - timedelta(seconds=1))
        self.assertTrue(self.verify(self.owner, now=locked_until))
        saved = self.saved(self.owner)
        self.assertIsNone(saved.password_check_locked_until)
        self.assertEqual(saved.password_check_failures, 0)

    def test_after_the_lock_ends_a_wrong_password_counts_from_zero(self):
        locked_until = self.lock(self.owner)
        later = locked_until + timedelta(seconds=1)
        self.assertFalse(self.verify(self.owner, WRONG, now=later))
        saved = self.saved(self.owner)
        self.assertEqual(saved.password_check_failures, 1)
        self.assertIsNone(saved.password_check_locked_until)

    def test_passwords_that_are_not_proper_text_count_as_wrong_without_hashing(self):
        with mock.patch.object(User, "check_password") as check:
            for count, bad in enumerate((None, "", 123, ["x"]), start=1):
                with self.subTest(password=bad):
                    self.assertFalse(self.verify(self.owner, password=bad))
                    self.assertEqual(
                        self.saved(self.owner).password_check_failures, count
                    )
            check.assert_not_called()

    def test_a_password_that_is_too_long_is_not_hashed(self):
        with mock.patch.object(User, "check_password", return_value=False) as check:
            self.assertFalse(self.verify(self.owner, "x" * (MAX_PASSWORD_LENGTH + 1)))
            check.assert_not_called()
            self.assertFalse(self.verify(self.owner, "x" * MAX_PASSWORD_LENGTH))
            check.assert_called_once()
        self.assertEqual(self.saved(self.owner).password_check_failures, 2)

    def test_a_user_with_no_usable_password_fails_and_counts(self):
        user = make_user("+255700000007", business=self.shop, role="manager")
        user.set_unusable_password()
        user.save()
        self.assertFalse(self.verify(user))
        self.assertEqual(self.saved(user).password_check_failures, 1)

    def test_nobody_logged_in_or_an_unknown_user_is_refused(self):
        for actor in (None, AnonymousUser(), User(pk=new_uuid7())):
            with self.subTest(actor=actor):
                with self.assertRaises(PasswordCheckNotAllowed):
                    verify_current_password(actor=actor, password=PASSWORD)

    def test_a_deactivated_user_is_refused(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        with self.assertRaises(PasswordCheckNotAllowed):
            self.verify(self.owner)
        self.assertEqual(self.saved(self.owner).password_check_failures, 0)

    def test_a_user_of_a_suspended_shop_is_refused(self):
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        with self.assertRaises(PasswordCheckNotAllowed):
            self.verify(self.owner)
        self.assertEqual(self.saved(self.owner).password_check_failures, 0)

    def test_a_platform_admin_can_check_their_own_password(self):
        self.assertTrue(self.verify(self.admin))
        self.assertFalse(self.verify(self.admin, WRONG))
        self.assertEqual(self.saved(self.admin).password_check_failures, 1)

    def test_one_users_wrong_tries_do_not_affect_another_user(self):
        for _ in range(3):
            self.assertFalse(self.verify(self.juma, WRONG))
        self.assertEqual(self.saved(self.juma).password_check_failures, 3)
        self.assertEqual(self.saved(self.owner).password_check_failures, 0)
        self.assertTrue(self.verify(self.owner))

    def test_the_counter_is_lost_if_a_caller_checks_inside_a_transaction_that_rolls_back(self):
        # This pins a known hazard so nobody forgets it: callers must check the
        # password BEFORE opening their own transaction.
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                self.assertFalse(self.verify(self.owner, WRONG))
                raise RuntimeError("the approval was refused")
        self.assertEqual(self.saved(self.owner).password_check_failures, 0)

    def test_the_counter_survives_when_the_caller_checks_before_its_own_transaction(self):
        self.assertFalse(self.verify(self.owner, WRONG))
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                raise RuntimeError("the approval was refused")
        self.assertEqual(self.saved(self.owner).password_check_failures, 1)

    def test_nothing_is_written_to_the_audit_trail(self):
        self.assertTrue(self.verify(self.owner))
        self.lock(self.owner)
        with self.assertRaises(PasswordCheckLocked):
            self.verify(self.owner)
        self.assertEqual(AuditEntry.objects.count(), 0)