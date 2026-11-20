"""The audit table is unchangeable, in the model and in PostgreSQL itself."""
from django.db import IntegrityError, connection, transaction
from django.db.models import ProtectedError
from django.test import TestCase

from accounts.models import Business, User
from audit.models import AuditEntry, AuditRecordImmutable


def run_sql(sql, params=None):
    """Run SQL directly, the way someone with database access could."""
    with connection.cursor() as cursor:
        cursor.execute(sql, params)


class AuditImmutabilityTests(TestCase):
    """These use the temporary test database, built from the migrations."""

    def make_entry(self, **fields):
        data = {"action": "auth.login", "actor_name": "Test Person"}
        data.update(fields)
        return AuditEntry.objects.create(**data)

    def test_the_two_triggers_exist(self):
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT tgname FROM pg_trigger "
                "WHERE tgrelid = 'audit_auditentry'::regclass AND NOT tgisinternal "
                "ORDER BY tgname"
            )
            names = [row[0] for row in cursor.fetchall()]
        self.assertEqual(
            names, ["audit_entry_no_truncate", "audit_entry_no_update_delete"]
        )

    def test_a_direct_sql_update_is_refused_by_the_database(self):
        entry = self.make_entry()
        with self.assertRaises(IntegrityError), transaction.atomic():
            run_sql(
                "UPDATE audit_auditentry SET reason = %s WHERE id = %s",
                ["changed", entry.id],
            )
        entry.refresh_from_db()
        self.assertEqual(entry.reason, "")

    def test_a_direct_sql_delete_is_refused_by_the_database(self):
        entry = self.make_entry()
        with self.assertRaises(IntegrityError), transaction.atomic():
            run_sql("DELETE FROM audit_auditentry WHERE id = %s", [entry.id])
        self.assertTrue(AuditEntry.objects.filter(pk=entry.pk).exists())

    def test_truncating_the_table_is_refused_by_the_database(self):
        self.make_entry()
        # The insert leaves deferred foreign-key checks pending, and PostgreSQL
        # refuses TRUNCATE for that reason before our trigger can run. Running
        # the checks now lets TRUNCATE reach our trigger.
        run_sql("SET CONSTRAINTS ALL IMMEDIATE")
        with self.assertRaises(IntegrityError) as caught, transaction.atomic():
            run_sql("TRUNCATE audit_auditentry")
        self.assertIn("can never be changed", str(caught.exception))
        self.assertEqual(AuditEntry.objects.count(), 1)

    def test_the_model_refuses_to_save_over_an_existing_record(self):
        entry = self.make_entry()
        entry.reason = "changed"
        with self.assertRaises(AuditRecordImmutable):
            entry.save()
        entry.refresh_from_db()
        self.assertEqual(entry.reason, "")

    def test_the_model_refuses_to_delete_a_record(self):
        entry = self.make_entry()
        with self.assertRaises(AuditRecordImmutable):
            entry.delete()
        self.assertTrue(AuditEntry.objects.filter(pk=entry.pk).exists())

    def test_inserting_new_records_still_works(self):
        for _ in range(3):
            self.make_entry()
        self.assertEqual(AuditEntry.objects.count(), 3)
        entry = AuditEntry.objects.first()
        self.assertEqual(entry.id.version, 7)
        self.assertIsNotNone(entry.created_at)
        self.assertEqual(entry.outcome, "success")

    def test_a_shop_named_in_the_trail_cannot_be_deleted(self):
        shop = Business.objects.create(name="Shop")
        self.make_entry(
            business=shop, action="business.suspended",
            actor_name="Platform Admin", reason="test",
        )
        with self.assertRaises(ProtectedError):
            shop.delete()
        self.assertTrue(Business.objects.filter(pk=shop.pk).exists())

    def test_a_person_named_in_the_trail_cannot_be_deleted(self):
        shop = Business.objects.create(name="Shop")
        owner = User.objects.create(
            phone_number="+255700000001", full_name="Owner",
            business=shop, role="owner",
        )
        self.make_entry(business=shop, actor=owner, actor_name="Owner")
        with self.assertRaises(ProtectedError):
            owner.delete()
        self.assertTrue(User.objects.filter(pk=owner.pk).exists())