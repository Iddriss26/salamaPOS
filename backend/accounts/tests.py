from django.core.exceptions import FieldDoesNotExist
from django.db import models
from django.test import SimpleTestCase

from accounts.models import Business, User
from core.phone import InvalidPhoneNumber


class BusinessModelTests(SimpleTestCase):
    """No database is used in this file."""

    def test_has_base_fields_and_shop_fields(self):
        names = {field.name for field in Business._meta.local_fields}
        self.assertTrue({"id", "created_at", "updated_at", "name", "is_active"} <= names)


class UserModelTests(SimpleTestCase):
    def test_logs_in_with_the_phone_number(self):
        self.assertEqual(User.USERNAME_FIELD, "phone_number")

    def test_phone_number_is_unique(self):
        self.assertTrue(User._meta.get_field("phone_number").unique)

    def test_has_no_email_field(self):
        with self.assertRaises(FieldDoesNotExist):
            User._meta.get_field("email")

    def test_role_choices_are_owner_and_manager(self):
        self.assertEqual([value for value, _ in User.Role.choices], ["owner", "manager"])

    def test_business_is_optional_and_protected(self):
        field = User._meta.get_field("business")
        self.assertTrue(field.null)
        self.assertIs(field.remote_field.on_delete, models.PROTECT)

    def test_database_constraints_exist(self):
        names = {constraint.name for constraint in User._meta.constraints}
        self.assertEqual(names, {"one_owner_per_business", "user_role_matches_business"})

    def test_password_is_stored_as_a_hash(self):
        user = User(phone_number="+255788888888", full_name="Test")
        user.set_password("a-long-test-password")
        self.assertNotEqual(user.password, "a-long-test-password")
        self.assertTrue(user.check_password("a-long-test-password"))

    def test_create_user_rejects_a_bad_number_before_touching_the_database(self):
        with self.assertRaises(InvalidPhoneNumber):
            User.objects.create_user("abc", password="a-long-test-password", full_name="Test")

    def test_lookup_by_an_invalid_number_finds_nobody(self):
        with self.assertRaises(User.DoesNotExist):
            User.objects.get_by_natural_key("abc")