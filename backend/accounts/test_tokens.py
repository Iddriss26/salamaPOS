"""Login tokens: issue, check and cancel (piece 2b)."""
import hashlib
from datetime import timedelta

from django.contrib.auth.models import AnonymousUser
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.models import AuthToken, Business, User
from accounts.tokens import (
    TOKEN_LIFETIME,
    TokenNotAllowed,
    check_token,
    issue_token,
    revoke_token,
)
from core.ids import new_uuid7


class TokenSettingsTests(SimpleTestCase):
    """No database is used."""

    def test_a_token_lives_fourteen_days(self):
        self.assertEqual(TOKEN_LIFETIME, timedelta(days=14))


class TokenTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.user = User.objects.create(
            phone_number="+255700000001", full_name="Owner",
            business=self.shop, role="owner",
        )
        self.device_id = new_uuid7()

    def issue(self, **fields):
        data = {"user": self.user, "device_id": self.device_id, "now": self.now}
        data.update(fields)
        return issue_token(**data)

    # ---- issue ----

    def test_issue_returns_a_long_random_token_and_its_row(self):
        raw, row = self.issue()
        self.assertEqual(len(raw), 43)
        self.assertEqual(row.user_id, self.user.id)
        self.assertEqual(row.device_id, self.device_id)
        self.assertIsNone(row.revoked_at)

    def test_only_the_fingerprint_is_stored(self):
        raw, row = self.issue()
        stored = AuthToken.objects.values().get(pk=row.pk)
        self.assertEqual(
            stored["token_hash"], hashlib.sha256(raw.encode()).hexdigest()
        )
        self.assertNotIn(raw, [str(value) for value in stored.values()])

    def test_the_expiry_is_fourteen_days_from_now(self):
        _, row = self.issue()
        self.assertEqual(row.expires_at, self.now + timedelta(days=14))

    def test_two_tokens_are_different(self):
        first, _ = self.issue()
        second, _ = self.issue()
        self.assertNotEqual(first, second)
        self.assertEqual(AuthToken.objects.count(), 2)

    def test_issue_is_refused_for_people_who_may_not_hold_a_token(self):
        inactive = User.objects.create(
            phone_number="+255700000002", full_name="Gone",
            business=self.shop, role="manager", is_active=False,
        )
        closed_shop = Business.objects.create(name="Closed", is_active=False)
        in_closed_shop = User.objects.create(
            phone_number="+255700000003", full_name="Closed Owner",
            business=closed_shop, role="owner",
        )
        platform_admin = User.objects.create_superuser(
            "0712 345 678", password="a-long-test-password",
            full_name="Platform Admin",
        )
        unsaved = User(phone_number="+255700000004", full_name="Nobody")
        people = [
            ("nobody", None),
            ("anonymous", AnonymousUser()),
            ("inactive", inactive),
            ("closed shop", in_closed_shop),
            ("platform admin", platform_admin),
            ("unsaved", unsaved),
        ]
        for label, person in people:
            with self.subTest(person=label):
                with self.assertRaises(TokenNotAllowed):
                    self.issue(user=person)
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_issue_is_refused_for_a_bad_device_id(self):
        for bad in [None, "not-a-uuid", str(new_uuid7()), 123]:
            with self.subTest(device=str(bad)[:12]):
                with self.assertRaises(TokenNotAllowed):
                    self.issue(device_id=bad)
        self.assertEqual(AuthToken.objects.count(), 0)

    # ---- check ----

    def test_a_good_token_is_accepted(self):
        raw, row = self.issue()
        found = check_token(raw, now=self.now)
        self.assertEqual(found.pk, row.pk)
        self.assertEqual(found.user, self.user)
        self.assertEqual(found.device_id, self.device_id)

    def test_things_that_are_not_tokens_are_refused(self):
        raw, _ = self.issue()
        bad_values = [
            None, 123, b"bytes", "", "short", "x" * 43, raw + "x", raw[:-1],
            " " + raw, raw + "\n", "é" * 43, "\ud800" * 43, "a" * 100000,
        ]
        for bad in bad_values:
            with self.subTest(value=repr(bad)[:20]):
                self.assertIsNone(check_token(bad, now=self.now))

    def test_a_token_stops_working_at_its_expiry_time(self):
        raw, row = self.issue()
        just_before = row.expires_at - timedelta(seconds=1)
        self.assertIsNotNone(check_token(raw, now=just_before))
        self.assertIsNone(check_token(raw, now=row.expires_at))
        self.assertIsNone(check_token(raw, now=row.expires_at + timedelta(days=1)))

    def test_a_cancelled_token_is_refused(self):
        raw, row = self.issue()
        revoke_token(row, now=self.now)
        self.assertIsNone(check_token(raw, now=self.now))

    def test_a_deactivated_user_is_refused(self):
        raw, _ = self.issue()
        User.objects.filter(pk=self.user.pk).update(is_active=False)
        self.assertIsNone(check_token(raw, now=self.now))

    def test_a_user_in_a_suspended_shop_is_refused(self):
        raw, _ = self.issue()
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        self.assertIsNone(check_token(raw, now=self.now))

    # ---- cancel ----

    def test_cancelling_works_once_and_keeps_the_first_time(self):
        _, row = self.issue()
        first = self.now
        later = self.now + timedelta(hours=1)
        self.assertTrue(revoke_token(row, now=first))
        self.assertFalse(revoke_token(row, now=later))
        self.assertEqual(AuthToken.objects.get(pk=row.pk).revoked_at, first)

    def test_cancelling_nothing_is_safe(self):
        self.assertFalse(revoke_token(None, now=self.now))
        never_saved = AuthToken(
            user=self.user, token_hash="a" * 64,
            device_id=self.device_id, expires_at=self.now,
        )
        self.assertFalse(revoke_token(never_saved, now=self.now))

    def test_cancelling_one_token_leaves_the_others_working(self):
        first_raw, first_row = self.issue()
        second_raw, _ = self.issue(device_id=new_uuid7())
        revoke_token(first_row, now=self.now)
        self.assertIsNone(check_token(first_raw, now=self.now))
        self.assertIsNotNone(check_token(second_raw, now=self.now))