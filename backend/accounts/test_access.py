"""The central permission check, rule by rule."""
from django.contrib.auth.models import AnonymousUser
from django.test import SimpleTestCase, TestCase

from accounts.access import has_permission
from accounts.models import Business, PermissionGrant, User
from accounts.permissions import OWNER_ONLY_NAMES, PERMISSIONS, UnknownPermission


class NobodyLoggedInTests(SimpleTestCase):
    """No database is used: these are decided before any query."""

    def test_an_unknown_name_raises_even_when_nobody_is_logged_in(self):
        with self.assertRaises(UnknownPermission):
            has_permission(None, "sales.creat")

    def test_nobody_logged_in_is_denied(self):
        self.assertFalse(has_permission(None, "sales.create"))
        self.assertFalse(has_permission(AnonymousUser(), "sales.create"))


class HasPermissionTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create(
            phone_number="+255700000001", full_name="Owner",
            business=self.shop, role="owner",
        )
        self.juma = User.objects.create(
            phone_number="+255700000002", full_name="Juma",
            business=self.shop, role="manager",
        )
        self.neema = User.objects.create(
            phone_number="+255700000003", full_name="Neema",
            business=self.shop, role="manager",
        )

    def fresh(self, user):
        """Load the user again, as the API will do for every request."""
        return User.objects.get(pk=user.pk)

    def grant(self, user, name):
        return PermissionGrant.objects.create(
            user=user, permission=name, granted_by=self.owner
        )

    def test_the_owner_passes_every_permission(self):
        owner = self.fresh(self.owner)
        for permission in PERMISSIONS:
            with self.subTest(name=permission.name):
                self.assertTrue(has_permission(owner, permission.name))

    def test_a_manager_without_grants_is_denied_everything(self):
        juma = self.fresh(self.juma)
        for permission in PERMISSIONS:
            with self.subTest(name=permission.name):
                self.assertFalse(has_permission(juma, permission.name))

    def test_a_manager_passes_only_what_was_granted(self):
        self.grant(self.juma, "sales.create")
        juma = self.fresh(self.juma)
        neema = self.fresh(self.neema)
        self.assertTrue(has_permission(juma, "sales.create"))
        self.assertFalse(has_permission(juma, "products.view"))
        self.assertFalse(has_permission(neema, "sales.create"))

    def test_revoking_a_grant_removes_access(self):
        grant = self.grant(self.juma, "sales.create")
        self.assertTrue(has_permission(self.fresh(self.juma), "sales.create"))
        grant.delete()
        self.assertFalse(has_permission(self.fresh(self.juma), "sales.create"))

    def test_a_manager_never_passes_an_owner_only_permission(self):
        # bulk_create skips PermissionGrant.save(), so this plants a row that
        # the model would normally refuse. The check must still deny it.
        PermissionGrant.objects.bulk_create(
            [
                PermissionGrant(user=self.juma, permission=name, granted_by=self.owner)
                for name in OWNER_ONLY_NAMES
            ]
        )
        juma = self.fresh(self.juma)
        for name in OWNER_ONLY_NAMES:
            with self.subTest(name=name):
                self.assertFalse(has_permission(juma, name))

    def test_an_unknown_name_raises_for_owner_and_manager(self):
        for user in (self.fresh(self.owner), self.fresh(self.juma)):
            with self.subTest(user=user.full_name):
                with self.assertRaises(UnknownPermission):
                    has_permission(user, "sales.creat")

    def test_a_deactivated_owner_is_denied_everything(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        owner = self.fresh(self.owner)
        for permission in PERMISSIONS:
            with self.subTest(name=permission.name):
                self.assertFalse(has_permission(owner, permission.name))

    def test_a_deactivated_manager_with_grants_is_denied(self):
        self.grant(self.juma, "sales.create")
        User.objects.filter(pk=self.juma.pk).update(is_active=False)
        self.assertFalse(has_permission(self.fresh(self.juma), "sales.create"))

    def test_a_suspended_shop_locks_out_the_owner_and_managers(self):
        self.grant(self.juma, "sales.create")
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        self.assertFalse(has_permission(self.fresh(self.owner), "sales.create"))
        self.assertFalse(has_permission(self.fresh(self.juma), "sales.create"))
        # Reactivating the shop restores access.
        Business.objects.filter(pk=self.shop.pk).update(is_active=True)
        self.assertTrue(has_permission(self.fresh(self.owner), "sales.create"))
        self.assertTrue(has_permission(self.fresh(self.juma), "sales.create"))

    def test_a_platform_admin_passes_no_shop_permission(self):
        admin = User.objects.create(
            phone_number="+255700000009", full_name="Platform Admin",
            is_staff=True, is_superuser=True,
        )
        admin = self.fresh(admin)
        self.assertTrue(admin.is_superuser)
        for permission in PERMISSIONS:
            with self.subTest(name=permission.name):
                self.assertFalse(has_permission(admin, permission.name))
                