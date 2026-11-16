from django.conf import settings
from django.db import connection
from django.test import SimpleTestCase, TestCase


class TestSettingsSafetyTests(SimpleTestCase):
    """No database is used in this test."""

    def test_tests_use_the_test_settings_and_the_test_account(self):
        database = settings.DATABASES['default']
        self.assertEqual(settings.SETTINGS_MODULE, 'config.settings_test')
        self.assertEqual(database['USER'], 'salamapos_test')
        self.assertNotEqual(database['NAME'], 'salamapos')


class TestDatabaseIsTheTemporaryOneTests(TestCase):
    """This test uses the temporary database that Django creates and deletes."""

    def test_runs_in_a_temporary_database_as_the_test_account(self):
        with connection.cursor() as cursor:
            cursor.execute('select current_database(), current_user')
            database, user = cursor.fetchone()
        self.assertEqual(user, 'salamapos_test')
        self.assertTrue(database.startswith('test_'))
        self.assertNotEqual(database, 'salamapos')