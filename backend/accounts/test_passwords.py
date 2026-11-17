"""Password hashing rules (Decision 8): Argon2 first, old hashes upgraded."""
from django.conf import settings
from django.contrib.auth.hashers import make_password
from django.test import SimpleTestCase, TestCase

from accounts.models import User

RAW = "a-long-test-password"


class Argon2SettingsTests(SimpleTestCase):
    """No database is used in these two tests."""

    def test_argon2_is_the_first_hasher(self):
        self.assertEqual(
            settings.PASSWORD_HASHERS[0],
            "django.contrib.auth.hashers.Argon2PasswordHasher",
        )

    def test_new_passwords_are_stored_as_argon2(self):
        user = User(phone_number="+255700000001", full_name="Test")
        user.set_password(RAW)
        self.assertTrue(user.password.startswith("argon2$"))
        self.assertTrue(user.check_password(RAW))


class PasswordUpgradeTests(TestCase):
    """These use the temporary test database."""

    def make_user_with_old_hash(self):
        return User.objects.create(
            phone_number="+255700000001",
            full_name="Old Hash",
            password=make_password(RAW, hasher="pbkdf2_sha256"),
        )

    def test_a_password_saved_the_old_way_still_works_and_is_upgraded(self):
        user = self.make_user_with_old_hash()
        self.assertTrue(user.password.startswith("pbkdf2_sha256$"))

        saved = User.objects.get(pk=user.pk)
        self.assertTrue(saved.check_password(RAW))  # a correct login upgrades it

        upgraded = User.objects.get(pk=user.pk)
        self.assertTrue(upgraded.password.startswith("argon2$"))
        self.assertTrue(upgraded.check_password(RAW))

    def test_a_wrong_password_is_rejected_and_the_hash_is_not_changed(self):
        user = self.make_user_with_old_hash()
        before = user.password

        saved = User.objects.get(pk=user.pk)
        self.assertFalse(saved.check_password("a-wrong-password"))
        self.assertEqual(User.objects.get(pk=user.pk).password, before)