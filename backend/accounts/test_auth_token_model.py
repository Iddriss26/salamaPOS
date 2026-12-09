"""The login token table (piece 2a). Only fingerprints are stored."""
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.models import AuthToken, Business, User
from core.ids import new_uuid7

GOOD_HASH = "a" * 64
OTHER_HASH = "b" * 64


class AuthTokenDefinitionTests(SimpleTestCase):
    """No database is used."""

    def test_there_is_no_field_that_could_hold_the_raw_token(self):
        names = {field.name for field in AuthToken._meta.get_fields()}
        self.assertIn("token_hash", names)
        self.assertNotIn("token", names)

    def test_revoked_at_may_be_empty(self):
        self.assertTrue(AuthToken._meta.get_field("revoked_at").null)

    def test_the_string_form_does_not_show_the_fingerprint(self):
        token = AuthToken(token_hash=GOOD_HASH, user_id=new_uuid7())
        self.assertNotIn(GOOD_HASH, str(token))


class AuthTokenRulesTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.shop = Business.objects.create(name="Shop")
        self.user = User.objects.create(
            phone_number="+255700000001", full_name="Owner",
            business=self.shop, role="owner",
        )
        self.expires = timezone.now() + timedelta(days=14)

    def make_token(self, **fields):
        data = {
            "user": self.user, "token_hash": GOOD_HASH,
            "device_id": new_uuid7(), "expires_at": self.expires,
        }
        data.update(fields)
        return AuthToken.objects.create(**data)

    def test_a_token_is_saved_and_read_back(self):
        device_id = new_uuid7()
        token = self.make_token(device_id=device_id)
        saved = AuthToken.objects.get(pk=token.pk)
        self.assertEqual(saved.user_id, self.user.id)
        self.assertEqual(saved.device_id, device_id)
        self.assertEqual(saved.expires_at, self.expires)
        self.assertIsNone(saved.revoked_at)
        self.assertEqual(saved.id.version, 7)

    def test_two_tokens_cannot_have_the_same_fingerprint(self):
        self.make_token()
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_token()

    def test_one_user_can_hold_several_tokens(self):
        self.make_token()
        self.make_token(token_hash=OTHER_HASH)
        self.assertEqual(self.user.auth_tokens.count(), 2)

    def test_a_value_that_is_not_a_sha256_fingerprint_is_refused(self):
        bad_values = ["", "abc", "A" * 64, "g" * 64, "a" * 63]
        for bad in bad_values:
            with self.subTest(length=len(bad), start=bad[:3]):
                with self.assertRaises(IntegrityError), transaction.atomic():
                    self.make_token(token_hash=bad)

    def test_a_device_id_is_required(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_token(device_id=None)

    def test_a_token_can_be_marked_revoked(self):
        token = self.make_token()
        now = timezone.now()
        AuthToken.objects.filter(pk=token.pk).update(revoked_at=now)
        self.assertEqual(AuthToken.objects.get(pk=token.pk).revoked_at, now)