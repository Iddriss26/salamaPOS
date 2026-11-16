"""Settings used ONLY when running automated tests (python manage.py test).

Safety rules:
- Tests use their own PostgreSQL account (salamapos_test) and their own
  credentials file, backend/.env.test. That file is never committed and must
  never be deployed.
- Tests can never touch the real database: this file refuses to start if it
  would use the real database name or the application's database account.
"""
import os

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

from .settings import *  # noqa: F401,F403
from .settings import BASE_DIR, DATABASES as _REAL_DATABASES

_real = _REAL_DATABASES['default']
_REAL_DB_NAME = _real['NAME']
_REAL_DB_USER = _real['USER']

load_dotenv(BASE_DIR / '.env.test')

for _required in ('TEST_DB_USER', 'TEST_DB_PASSWORD'):
    if _required not in os.environ:
        raise ImproperlyConfigured(
            f'{_required} is missing. Create backend/.env.test '
            '(see backend/.env.test.example).'
        )

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        # Never the real name. Django creates "test_" + this name, runs the
        # tests inside it, and deletes it afterwards.
        'NAME': 'salamapos_testrun',
        'USER': os.environ['TEST_DB_USER'],
        'PASSWORD': os.environ['TEST_DB_PASSWORD'],
        'HOST': os.environ.get('TEST_DB_HOST', 'localhost'),
        'PORT': os.environ.get('TEST_DB_PORT', '5432'),
    }
}

# Safeguard: refuse to start if tests could reach the real database.
_test_name = DATABASES['default']['NAME']
_temporary_name = 'test_' + _test_name
_real_names = {_REAL_DB_NAME, 'salamapos'}
if (
    DATABASES['default']['USER'] == _REAL_DB_USER
    or _test_name in _real_names
    or _temporary_name in _real_names
):
    raise ImproperlyConfigured(
        "Test settings must never use the real database or the application's "
        'database account.'
    )