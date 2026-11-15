import uuid

from django.db import models
from django.test import SimpleTestCase

from core.ids import new_uuid7
from core.models import BaseModel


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


class BaseModelTests(SimpleTestCase):
    """These inspect the model definition and never save any rows."""

    def fields(self):
        return {field.name: field for field in BaseModel._meta.local_fields}

    def test_is_abstract(self):
        self.assertTrue(BaseModel._meta.abstract)

    def test_id_is_a_uuid_primary_key_made_by_new_uuid7(self):
        field = self.fields()['id']
        self.assertIsInstance(field, models.UUIDField)
        self.assertTrue(field.primary_key)
        self.assertIs(field.default, new_uuid7)
        self.assertFalse(field.editable)

    def test_has_server_set_created_and_updated_times(self):
        fields = self.fields()
        self.assertTrue(fields['created_at'].auto_now_add)
        self.assertTrue(fields['updated_at'].auto_now)