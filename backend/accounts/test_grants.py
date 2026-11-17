"""The PermissionGrant table (Decision 9, Option B)."""
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import SimpleTestCase, TestCase

from accounts.models import Business, PermissionGrant, User
from accounts.permissions import OWNER_ONLY_NAMES, UnknownPermission


class GrantNameRulesTests(SimpleTestCase):
    """These fail before any database is used, so no database is needed."""

    def test_an_unknown_permission_name_is_rejected(self):
        with self.assertRaises(UnknownPermission):
            PermissionGrant(permission="sales.creat").save()

    def test_owner_only_permissions_are_rejected(self):
        for name in OWNER_ONLY_NAMES:
            with self.subTest(name=name):
                with self.assertRaises(ValueError) as caught:
                    PermissionGrant(permission=name).save()
                self.assertNotIsInstance(caught.exception, UnknownPermission)


class PermissionGrantDatabaseTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create(
            phone_number="+255700000001", full_name="Owner", business=shop, role="owner"
        )
        self.juma = User.objects.create(
            phone_number="+255700000002", full_name="Juma", business=shop, role="manager"
        )
        self.neema = User.objects.create(
            phone_number="+255700000003", full_name="Neema", business=shop, role="manager"
        )

    def grant(self, user, name):
        return PermissionGrant.objects.create(
            user=user, permission=name, granted_by=self.owner
        )

    def test_a_grant_is_saved_with_who_gave_it_and_when(self):
        grant = self.grant(self.juma, "sales.create")
        saved = PermissionGrant.objects.get(pk=grant.pk)
        self.assertEqual(saved.user, self.juma)
        self.assertEqual(saved.granted_by, self.owner)
        self.assertEqual(saved.permission, "sales.create")
        self.assertEqual(saved.id.version, 7)
        self.assertIsNotNone(saved.created_at)

    def test_the_same_grant_twice_is_blocked_by_the_database(self):
        self.grant(self.juma, "sales.create")
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.grant(self.juma, "sales.create")

    def test_two_users_can_hold_the_same_permission(self):
        self.grant(self.juma, "sales.create")
        self.grant(self.neema, "sales.create")
        self.assertEqual(PermissionGrant.objects.filter(permission="sales.create").count(), 2)

    def test_one_user_can_hold_many_permissions(self):
        self.grant(self.juma, "sales.create")
        self.grant(self.juma, "products.view_cost")
        self.assertEqual(self.juma.permission_grants.count(), 2)

    def test_granted_by_is_required(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            PermissionGrant.objects.create(user=self.juma, permission="sales.create")

    def test_deleting_a_user_deletes_their_grants(self):
        self.grant(self.juma, "sales.create")
        self.juma.delete()
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_a_user_who_granted_permissions_cannot_be_deleted(self):
        self.grant(self.juma, "sales.create")
        with self.assertRaises(ProtectedError):
            self.owner.delete()
        self.assertTrue(User.objects.filter(pk=self.owner.pk).exists())