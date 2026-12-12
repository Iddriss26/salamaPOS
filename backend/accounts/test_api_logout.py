"""The logout endpoint: POST /api/auth/logout/ (piece 2d-3)."""
from datetime import timedelta
from unittest import mock

from django.utils import timezone
from rest_framework.test import APITestCase

from accounts.login_service import logout
from accounts.models import AuthToken, Business, Device, User
from accounts.tokens import check_token
from audit.models import AuditEntry
from core.ids import new_uuid7

LOGIN_URL = "/api/auth/login/"
LOGOUT_URL = "/api/auth/logout/"
PASSWORD = "a-long-correct-password"
OWNER_PHONE = "0712 345 678"


class LogoutTests(APITestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create_user(
            OWNER_PHONE, PASSWORD, full_name="Asha",
            business=self.shop, role="owner",
        )
        self.device = self.make_device()

    def make_device(self, status="authorized"):
        data = {
            "business": self.shop, "name": "Phone", "platform": "android",
            "registered_by": self.owner, "status": status,
        }
        if status == "authorized":
            data.update(authorized_at=self.now, authorized_via="owner_approval")
        return Device.objects.create(**data)

    def log_in(self, device_id=None):
        """Log in through the real endpoint. Returns the raw token."""
        response = self.client.post(
            LOGIN_URL,
            {
                "country": "TZ",
                "phone": OWNER_PHONE,
                "password": PASSWORD,
                "device_id": str(device_id or self.device.id),
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        return response.json()["token"]

    def post_logout(self, raw_token):
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {raw_token}")
        response = self.client.post(LOGOUT_URL)
        self.client.credentials()
        return response

    def logout_records(self):
        return AuditEntry.objects.filter(action="auth.logout")

    # ---- 204: logged out ----

    def test_logout_gives_204_with_no_body_and_cancels_the_token(self):
        raw = self.log_in()
        response = self.post_logout(raw)
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.content, b"")
        self.assertIsNone(check_token(raw))
        self.assertIsNotNone(AuthToken.objects.get().revoked_at)

    def test_logout_writes_one_record_with_the_person_shop_and_device(self):
        raw = self.log_in()
        self.post_logout(raw)
        entry = self.logout_records().get()
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.business_id, self.shop.id)
        self.assertEqual(entry.device_id, self.device.id)

    def test_the_audit_trail_never_holds_the_raw_token(self):
        raw = self.log_in()
        self.post_logout(raw)
        for entry in AuditEntry.objects.all():
            self.assertNotIn(raw, str(entry.new_value))
            self.assertNotIn(raw, str(entry.previous_value))
            self.assertNotIn(raw, entry.reason)

    def test_a_setup_access_device_can_log_out(self):
        raw = self.log_in(device_id=new_uuid7())  # a device not registered yet
        response = self.post_logout(raw)
        self.assertEqual(response.status_code, 204)
        self.assertIsNone(check_token(raw))
        self.assertIsNone(self.logout_records().get().device_id)

    def test_logout_cancels_only_this_token(self):
        other_phone = self.make_device()
        first = self.log_in()
        second = self.log_in(device_id=other_phone.id)
        self.assertEqual(self.post_logout(first).status_code, 204)
        self.assertIsNone(check_token(first))
        self.assertIsNotNone(check_token(second))

    # ---- 401: no valid token ----

    def test_a_second_logout_with_the_same_token_gives_401(self):
        raw = self.log_in()
        self.assertEqual(self.post_logout(raw).status_code, 204)
        self.assertEqual(self.post_logout(raw).status_code, 401)
        self.assertEqual(self.logout_records().count(), 1)

    def test_no_token_gives_401(self):
        response = self.client.post(LOGOUT_URL)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.logout_records().count(), 0)

    def test_a_wrong_token_gives_401(self):
        response = self.post_logout("not-a-real-token")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.logout_records().count(), 0)

    def test_an_expired_token_gives_401(self):
        raw = self.log_in()
        AuthToken.objects.update(expires_at=self.now - timedelta(hours=1))
        self.assertEqual(self.post_logout(raw).status_code, 401)
        self.assertEqual(self.logout_records().count(), 0)

    def test_a_deactivated_device_cannot_use_its_old_token_to_log_out(self):
        raw = self.log_in()
        Device.objects.filter(pk=self.device.pk).update(
            status="deactivated", deactivated_at=self.now,
        )
        self.assertEqual(self.post_logout(raw).status_code, 401)
        self.assertEqual(self.logout_records().count(), 0)

    # ---- other methods ----

    def test_get_is_not_allowed_and_does_not_log_out(self):
        raw = self.log_in()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {raw}")
        response = self.client.get(LOGOUT_URL)
        self.client.credentials()
        self.assertEqual(response.status_code, 405)
        self.assertIsNotNone(check_token(raw))
        self.assertEqual(self.logout_records().count(), 0)


class LogoutServiceTests(APITestCase):
    """The logout() service on its own."""

    def setUp(self):
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create_user(
            OWNER_PHONE, PASSWORD, full_name="Asha",
            business=self.shop, role="owner",
        )
        self.device = Device.objects.create(
            business=self.shop, name="Phone", platform="android",
            registered_by=self.owner, status="authorized",
            authorized_at=self.now, authorized_via="owner_approval",
        )
        response = self.client.post(
            LOGIN_URL,
            {
                "country": "TZ", "phone": OWNER_PHONE, "password": PASSWORD,
                "device_id": str(self.device.id),
            },
            format="json",
        )
        self.raw = response.json()["token"]
        self.token = check_token(self.raw)

    def test_logout_returns_true_once_then_false_and_records_only_once(self):
        self.assertTrue(logout(self.token, self.device))
        self.assertFalse(logout(self.token, self.device))
        self.assertEqual(AuditEntry.objects.filter(action="auth.logout").count(), 1)

    def test_if_the_record_cannot_be_written_the_token_stays_valid(self):
        with mock.patch("accounts.login_service.record", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                logout(self.token, self.device)
        self.assertIsNotNone(check_token(self.raw))
        self.assertEqual(AuditEntry.objects.filter(action="auth.logout").count(), 0)