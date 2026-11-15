import uuid

from django.test import SimpleTestCase

from core.ids import new_uuid7


class NewUuid7Tests(SimpleTestCase):
    """SimpleTestCase never touches the database, so these run anywhere."""

    def test_returns_standard_uuid_version_7(self):
        value = new_uuid7()
        self.assertIsInstance(value, uuid.UUID)
        self.assertEqual(value.version, 7)

    def test_uses_the_standard_uuid_variant(self):
        self.assertEqual(new_uuid7().variant, uuid.RFC_4122)

    def test_ten_thousand_ids_are_unique(self):
        ids = [new_uuid7() for _ in range(10000)]
        self.assertEqual(len(set(ids)), 10000)

    def test_ids_made_in_a_row_are_in_order(self):
        ids = [new_uuid7() for _ in range(1000)]
        self.assertEqual(ids, sorted(ids))