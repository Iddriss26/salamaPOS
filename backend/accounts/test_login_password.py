"""The login service, step 1: the password (piece 2c-2a)."""
import json
from datetime import timedelta
from unittest import mock

from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts import login_service
from accounts.login_service import (
    LOGIN_LOCK_DURATION,
    MAX_LOGIN_ATTEMPTS,
    LoginLocked,
    LoginRefused,
    check_login_password,
)
from accounts.models import Business, User
from audit.models import AuditEntry
from core.phone import InvalidPhoneNumber

PASSWORD = "a-long-correct-password"
PHONE = "0712 345 678"
OTHER_PHONE = "0713 345 678"
UNKNOWN_PHONE = "0754 123 456"


class LoginRulesTests(SimpleTestCase):
    """No database is used."""

    def test_five_wrong_tries_then_a_ten_minute_lock(self):
        self.assertEqual(MAX_LOGIN_ATTEMPTS, 5)
        self.assertEqual(LOGIN_LOCK_DURATION, timedelta(minutes=10))


class LoginPasswordTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.user = User.objects.create_user(
            PHONE, PASSWORD, full_name="Asha", business=self.shop, role="owner",
        )

    def attempt(self, password=PASSWORD, phone=PHONE, **kwargs):
        kwargs.setdefault("now", self.now)
        return check_login_password("TZ", phone, password, **kwargs)

    def fresh(self, user=None):
        return User.objects.get(pk=(user or self.user).pk)

    def wrong_tries(self, count):
        """Make wrong tries that must all be plainly refused (count 1 to 4)."""
        for _ in range(count):
            with self.assertRaises(LoginRefused):
                self.attempt("wrong-password")

    def lock_login(self):
        self.wrong_tries(MAX_LOGIN_ATTEMPTS - 1)
        with self.assertRaises(LoginLocked):
            self.attempt("wrong-password")

    # ---- finding the person ----

    def test_the_right_password_returns_the_person(self):
        self.assertEqual(self.attempt().pk, self.user.pk)

    def test_the_number_may_be_typed_in_the_usual_ways(self):
        for typed in ["0712 345 678", "712345678", "0712345678"]:
            with self.subTest(typed=typed):
                self.assertEqual(self.attempt(phone=typed).pk, self.user.pk)

    def test_a_number_that_cannot_be_understood_is_reported_and_not_counted(self):
        with self.assertRaises(InvalidPhoneNumber):
            self.attempt(phone="abc")
        self.assertEqual(self.fresh().login_failures, 0)

    def test_an_unknown_number_is_refused_and_leaves_no_record(self):
        with self.assertRaises(LoginRefused):
            self.attempt(phone=UNKNOWN_PHONE)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_unknown_number_and_wrong_password_give_the_same_answer(self):
        with self.assertRaises(LoginRefused) as unknown:
            self.attempt(phone=UNKNOWN_PHONE)
        with self.assertRaises(LoginRefused) as wrong:
            self.attempt("wrong-password")
        self.assertIs(type(unknown.exception), type(wrong.exception))
        self.assertEqual(str(unknown.exception), str(wrong.exception))

    def test_an_unknown_number_still_costs_one_password_check(self):
        with mock.patch.object(login_service, "check_password") as fake_check:
            fake_check.return_value = False
            with self.assertRaises(LoginRefused):
                self.attempt(phone=UNKNOWN_PHONE)
        self.assertEqual(fake_check.call_count, 1)

    # ---- counting wrong tries ----

    def test_a_wrong_password_is_counted_and_not_recorded(self):
        self.wrong_tries(1)
        self.assertEqual(self.fresh().login_failures, 1)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_right_password_resets_the_counter(self):
        self.wrong_tries(3)
        self.assertEqual(self.fresh().login_failures, 3)
        self.attempt()
        self.assertEqual(self.fresh().login_failures, 0)

    def test_things_that_are_not_passwords_count_as_wrong(self):
        for bad in [None, 123, "", "a" * 2000]:
            with self.subTest(value=repr(bad)[:12]):
                User.objects.filter(pk=self.user.pk).update(login_failures=0)
                with self.assertRaises(LoginRefused):
                    self.attempt(bad)
                self.assertEqual(self.fresh().login_failures, 1)

    # ---- the lock ----

    def test_the_fifth_wrong_password_locks_login_and_is_recorded_once(self):
        self.wrong_tries(MAX_LOGIN_ATTEMPTS - 1)
        with self.assertRaises(LoginLocked) as caught:
            self.attempt("wrong-password")
        expected = self.now + LOGIN_LOCK_DURATION
        self.assertEqual(caught.exception.locked_until, expected)

        saved = self.fresh()
        self.assertEqual(saved.login_locked_until, expected)
        self.assertEqual(saved.login_failures, 0)

        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "auth.login")
        self.assertEqual(entry.outcome, AuditEntry.Outcome.DENIED)
        self.assertEqual(entry.actor_name, "Unknown")
        self.assertIsNone(entry.actor)
        self.assertEqual(entry.business_id, self.shop.id)
        self.assertEqual(entry.target_id, self.user.id)

    def test_a_locked_person_is_refused_and_nothing_more_is_recorded(self):
        self.lock_login()
        for minutes in [0, 1, 9]:
            with self.subTest(minutes=minutes):
                with self.assertRaises(LoginLocked):
                    self.attempt(now=self.now + timedelta(minutes=minutes))
        self.assertEqual(AuditEntry.objects.count(), 1)
        self.assertEqual(self.fresh().login_failures, 0)

    def test_login_works_again_when_the_lock_ends(self):
        self.lock_login()
        with self.assertRaises(LoginLocked):
            self.attempt(now=self.now + LOGIN_LOCK_DURATION - timedelta(seconds=1))
        found = self.attempt(now=self.now + LOGIN_LOCK_DURATION)
        self.assertEqual(found.pk, self.user.pk)
        self.assertIsNone(self.fresh().login_locked_until)

    def test_after_a_lock_ends_counting_starts_fresh(self):
        self.lock_login()
        later = self.now + LOGIN_LOCK_DURATION + timedelta(minutes=1)
        with self.assertRaises(LoginRefused):
            self.attempt("wrong-password", now=later)
        saved = self.fresh()
        self.assertEqual(saved.login_failures, 1)
        self.assertIsNone(saved.login_locked_until)

    def test_one_persons_lock_does_not_affect_another_person(self):
        other = User.objects.create_user(
            OTHER_PHONE, PASSWORD, full_name="Juma",
            business=self.shop, role="manager",
        )
        self.lock_login()
        self.assertEqual(self.attempt(phone=OTHER_PHONE).pk, other.pk)

    # ---- the audit record ----

    def test_the_lock_record_holds_no_phone_number_or_password(self):
        self.lock_login()
        stored = json.dumps(AuditEntry.objects.values().get(), default=str)
        self.assertNotIn("712345678", stored)
        self.assertNotIn(PASSWORD, stored)
        self.assertNotIn("wrong-password", stored)

    def test_a_lock_on_a_platform_admin_is_recorded_without_a_shop(self):
        admin = User.objects.create_superuser(
            "0714 345 678", password=PASSWORD, full_name="Platform Admin",
        )
        for _ in range(MAX_LOGIN_ATTEMPTS - 1):
            with self.assertRaises(LoginRefused):
                self.attempt("wrong-password", phone="0714 345 678")
        with self.assertRaises(LoginLocked):
            self.attempt("wrong-password", phone="0714 345 678")
        entry = AuditEntry.objects.get()
        self.assertIsNone(entry.business)
        self.assertEqual(entry.target_id, admin.id)

    def test_a_failed_record_write_is_not_hidden_and_the_lock_stays(self):
        self.wrong_tries(MAX_LOGIN_ATTEMPTS - 1)
        with mock.patch.object(
            login_service, "record_denied", side_effect=RuntimeError("boom")
        ):
            with self.assertRaises(RuntimeError):
                self.attempt("wrong-password")
        self.assertEqual(
            self.fresh().login_locked_until, self.now + LOGIN_LOCK_DURATION
        )

    # ---- what this step does not do ----

    def test_this_step_does_not_judge_who_may_log_in(self):
        User.objects.filter(pk=self.user.pk).update(is_active=False)
        self.assertEqual(self.attempt().pk, self.user.pk)