import re

from django.test import SimpleTestCase

from accounts.permissions import (
    GRANTABLE_NAMES,
    OWNER_ONLY_NAMES,
    PERMISSIONS,
    STARTER_PRESET,
    Kind,
    UnknownPermission,
    get_permission,
    is_grantable,
    is_known,
)


class PermissionRegistryTests(SimpleTestCase):
    """Pure logic tests: no database is used."""

    def test_there_are_43_permissions(self):
        self.assertEqual(len(PERMISSIONS), 43)

    def test_group_sizes_match_the_approved_list(self):
        sizes = {kind: sum(1 for p in PERMISSIONS if p.kind is kind) for kind in Kind}
        self.assertEqual(sizes, {Kind.OWNER_ONLY: 8, Kind.GRANTABLE: 16, Kind.STARTER: 19})

    def test_names_are_unique_and_written_as_area_dot_action(self):
        names = [p.name for p in PERMISSIONS]
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            with self.subTest(name=name):
                self.assertRegex(name, r"^[a-z_]+\.[a-z_]+$")

    def test_every_permission_has_a_description(self):
        for permission in PERMISSIONS:
            with self.subTest(name=permission.name):
                self.assertTrue(permission.description.strip())

    def test_the_owner_only_set_is_exactly_the_approved_one(self):
        self.assertEqual(
            OWNER_ONLY_NAMES,
            {
                "users.manage", "permissions.manage", "devices.manage",
                "audit.view", "backups.manage", "settings.manage",
                "subscription.manage", "ai.configure",
            },
        )

    def test_owner_only_permissions_can_never_be_granted(self):
        for name in OWNER_ONLY_NAMES:
            with self.subTest(name=name):
                self.assertFalse(is_grantable(name))
                self.assertNotIn(name, GRANTABLE_NAMES)

    def test_grantable_and_starter_permissions_can_be_granted(self):
        self.assertEqual(len(GRANTABLE_NAMES), 35)
        for name in GRANTABLE_NAMES:
            with self.subTest(name=name):
                self.assertTrue(is_grantable(name))

    def test_the_starter_preset_is_exactly_the_starter_group(self):
        self.assertEqual(len(STARTER_PRESET), 19)
        self.assertTrue(STARTER_PRESET <= GRANTABLE_NAMES)
        self.assertTrue(STARTER_PRESET.isdisjoint(OWNER_ONLY_NAMES))

    def test_cost_and_profit_are_off_by_default_but_can_be_granted(self):
        for name in ("products.view_cost", "reports.view_profit"):
            with self.subTest(name=name):
                self.assertNotIn(name, STARTER_PRESET)
                self.assertIn(name, GRANTABLE_NAMES)

    def test_selling_basics_are_in_the_starter_preset(self):
        for name in ("sales.create", "products.view", "inventory.receive_stock"):
            with self.subTest(name=name):
                self.assertIn(name, STARTER_PRESET)

    def test_known_and_unknown_names(self):
        self.assertTrue(is_known("sales.create"))
        self.assertFalse(is_known("sales.creat"))
        self.assertFalse(is_known(""))

    def test_an_unknown_name_raises_instead_of_guessing(self):
        with self.assertRaises(UnknownPermission):
            get_permission("sales.creat")
        with self.assertRaises(UnknownPermission):
            is_grantable("sales.creat")