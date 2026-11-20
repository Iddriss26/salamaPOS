"""The permission service, rule by rule."""
from django.test import TestCase

from accounts.access import has_permission
from accounts.models import Business, PermissionGrant, User
from accounts.permissions import OWNER_ONLY_NAMES, STARTER_PRESET, UnknownPermission
from accounts.services import (
    ActorNotAllowed,
    InvalidTarget,
    NotGrantable,
    apply_starter_preset,
    grant_permission,
    revoke_permission,
)


class PermissionServiceTests(TestCase):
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
        self.other_shop = Business.objects.create(name="Other Shop")
        self.other_owner = User.objects.create(
            phone_number="+255700000004", full_name="Other Owner",
            business=self.other_shop, role="owner",
        )
        self.other_manager = User.objects.create(
            phone_number="+255700000005", full_name="Other Manager",
            business=self.other_shop, role="manager",
        )
        self.admin = User.objects.create(
            phone_number="+255700000009", full_name="Platform Admin",
            is_staff=True, is_superuser=True,
        )

    def fresh(self, user):
        """Load the user again, as the API will do for every request."""
        return User.objects.get(pk=user.pk)

    def grant(self, actor, target, name):
        return grant_permission(
            actor=self.fresh(actor), target=self.fresh(target), permission=name
        )

    def test_the_owner_can_grant_a_grantable_permission(self):
        created = self.grant(self.owner, self.juma, "sales.create")
        self.assertTrue(created)
        row = PermissionGrant.objects.get(user=self.juma, permission="sales.create")
        self.assertEqual(row.granted_by, self.owner)
        self.assertTrue(has_permission(self.fresh(self.juma), "sales.create"))

    def test_granting_twice_changes_nothing(self):
        self.assertTrue(self.grant(self.owner, self.juma, "sales.create"))
        self.assertFalse(self.grant(self.owner, self.juma, "sales.create"))
        self.assertEqual(PermissionGrant.objects.filter(user=self.juma).count(), 1)

    def test_a_grant_affects_only_the_target(self):
        self.grant(self.owner, self.juma, "sales.create")
        self.assertFalse(has_permission(self.fresh(self.neema), "sales.create"))

    def test_a_manager_cannot_grant(self):
        with self.assertRaises(ActorNotAllowed):
            self.grant(self.juma, self.neema, "sales.create")
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_a_deactivated_owner_cannot_grant(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        with self.assertRaises(ActorNotAllowed):
            self.grant(self.owner, self.juma, "sales.create")
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_an_owner_of_a_suspended_shop_cannot_grant(self):
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        with self.assertRaises(ActorNotAllowed):
            self.grant(self.owner, self.juma, "sales.create")
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_cannot_grant_to_a_manager_of_another_shop(self):
        with self.assertRaises(InvalidTarget):
            self.grant(self.owner, self.other_manager, "sales.create")
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_cannot_grant_to_an_owner(self):
        with self.assertRaises(InvalidTarget):
            self.grant(self.owner, self.owner, "sales.create")
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_cannot_grant_to_a_platform_admin(self):
        with self.assertRaises(InvalidTarget):
            self.grant(self.owner, self.admin, "sales.create")
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_owner_only_permissions_cannot_be_granted(self):
        for name in OWNER_ONLY_NAMES:
            with self.subTest(name=name):
                with self.assertRaises(NotGrantable):
                    self.grant(self.owner, self.juma, name)
        self.assertEqual(PermissionGrant.objects.count(), 0)

    def test_an_unknown_permission_raises_even_for_a_refused_actor(self):
        with self.assertRaises(UnknownPermission):
            self.grant(self.owner, self.juma, "sales.creat")
        with self.assertRaises(UnknownPermission):
            self.grant(self.juma, self.neema, "sales.creat")

    def test_a_deactivated_manager_can_be_granted_permissions(self):
        User.objects.filter(pk=self.juma.pk).update(is_active=False)
        self.assertTrue(self.grant(self.owner, self.juma, "sales.create"))
        # No effect while deactivated ...
        self.assertFalse(has_permission(self.fresh(self.juma), "sales.create"))
        # ... and it applies once the account is reactivated.
        User.objects.filter(pk=self.juma.pk).update(is_active=True)
        self.assertTrue(has_permission(self.fresh(self.juma), "sales.create"))

    def test_revoking_removes_access_and_reports_whether_anything_changed(self):
        self.grant(self.owner, self.juma, "sales.create")
        revoked = revoke_permission(
            actor=self.fresh(self.owner), target=self.fresh(self.juma),
            permission="sales.create",
        )
        self.assertTrue(revoked)
        self.assertFalse(has_permission(self.fresh(self.juma), "sales.create"))
        again = revoke_permission(
            actor=self.fresh(self.owner), target=self.fresh(self.juma),
            permission="sales.create",
        )
        self.assertFalse(again)

    def test_a_manager_cannot_revoke(self):
        self.grant(self.owner, self.neema, "sales.create")
        with self.assertRaises(ActorNotAllowed):
            revoke_permission(
                actor=self.fresh(self.juma), target=self.fresh(self.neema),
                permission="sales.create",
            )
        self.assertTrue(has_permission(self.fresh(self.neema), "sales.create"))

    def test_revoking_from_a_deactivated_manager_is_allowed(self):
        self.grant(self.owner, self.juma, "sales.create")
        User.objects.filter(pk=self.juma.pk).update(is_active=False)
        revoked = revoke_permission(
            actor=self.fresh(self.owner), target=self.fresh(self.juma),
            permission="sales.create",
        )
        self.assertTrue(revoked)
        self.assertEqual(PermissionGrant.objects.filter(user=self.juma).count(), 0)

    def test_the_starter_preset_grants_the_19_everyday_permissions(self):
        created = apply_starter_preset(
            actor=self.fresh(self.owner), target=self.fresh(self.juma)
        )
        self.assertEqual(created, 19)
        granted = set(
            PermissionGrant.objects.filter(user=self.juma).values_list("permission", flat=True)
        )
        self.assertEqual(granted, set(STARTER_PRESET))
        juma = self.fresh(self.juma)
        self.assertTrue(has_permission(juma, "sales.create"))
        self.assertFalse(has_permission(juma, "products.view_cost"))
        self.assertFalse(has_permission(juma, "reports.view_profit"))
        self.assertFalse(has_permission(self.fresh(self.neema), "sales.create"))

    def test_the_starter_preset_twice_adds_nothing(self):
        apply_starter_preset(actor=self.fresh(self.owner), target=self.fresh(self.juma))
        again = apply_starter_preset(
            actor=self.fresh(self.owner), target=self.fresh(self.juma)
        )
        self.assertEqual(again, 0)
        self.assertEqual(PermissionGrant.objects.filter(user=self.juma).count(), 19)

    def test_the_starter_preset_is_refused_for_a_manager_of_another_shop(self):
        with self.assertRaises(InvalidTarget):
            apply_starter_preset(
                actor=self.fresh(self.owner), target=self.fresh(self.other_manager)
            )
        self.assertEqual(PermissionGrant.objects.count(), 0)