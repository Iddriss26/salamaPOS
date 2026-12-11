"""The login endpoint: POST /api/auth/login/ (piece 2d-2)."""
from django.test import SimpleTestCase
from django.utils import timezone
from rest_framework.permissions import AllowAny
from rest_framework.test import APITestCase

from accounts.models import AuthToken, Business, Device, User
from accounts.tokens import check_token
from accounts.views import login_view
from audit.models import AuditEntry
from core.ids import new_uuid7

URL = "/api/auth/login/"
PASSWORD = "a-long-correct-password"
OWNER_PHONE = "0712 345 678"
MANAGER_PHONE = "0713 345 678"
UNKNOWN_PHONE = "0714 000 000"


class LoginViewSetupTests(SimpleTestCase):
    """No database is used."""

    def test_login_is_open_to_a_person_with_no_token(self):
        self.assertEqual(login_view.cls.authentication_classes, [])
        self.assertEqual(login_view.cls.permission_classes, [AllowAny])


class LoginEndpointTests(APITestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create_user(
            OWNER_PHONE, PASSWORD, full_name="Asha",
            business=self.shop, role="owner",
        )
        self.manager = User.objects.create_user(
            MANAGER_PHONE, PASSWORD, full_name="Juma",
            business=self.shop, role="manager",
        )
        self.device = self.make_device("authorized")

    def make_device(self, status="authorized", shop=None, registered_by=None):
        shop = shop or self.shop
        data = {
            "business": shop, "name": "Phone", "platform": "android",
            "registered_by": registered_by or self.owner, "status": status,
        }
        if status == "authorized":
            data.update(authorized_at=self.now, authorized_via="owner_approval")
        if status == "deactivated":
            data.update(deactivated_at=self.now)
        return Device.objects.create(**data)

    def post(self, without=(), **overrides):
        body = {
            "country": "TZ",
            "phone": OWNER_PHONE,
            "password": PASSWORD,
            "device_id": str(self.device.id),
        }
        body.update(overrides)
        for name in without:
            del body[name]
        return self.client.post(URL, body, format="json")

    def failures(self):
        return User.objects.get(pk=self.owner.pk).login_failures

    # ---- 200: logged in ----

    def test_an_owner_on_an_authorized_device_gets_a_token_and_full_access(self):
        response = self.post()
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(set(body), {"token", "access", "expires_at", "user"})
        self.assertEqual(body["access"], "full")
        self.assertEqual(body["user"], {"full_name": "Asha", "role": "owner"})
        row = AuthToken.objects.get()
        self.assertEqual(row.user_id, self.owner.id)
        self.assertEqual(row.device_id, self.device.id)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_a_manager_gets_the_manager_name_and_role(self):
        response = self.post(phone=MANAGER_PHONE)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["user"], {"full_name": "Juma", "role": "manager"}
        )

    def test_a_new_device_gets_setup_access(self):
        response = self.post(device_id=str(new_uuid7()))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["access"], "setup")

    def test_a_pending_device_gets_setup_access(self):
        pending = self.make_device("pending")
        response = self.post(device_id=str(pending.id))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["access"], "setup")

    def test_the_returned_token_is_a_real_token(self):
        body = self.post().json()
        found = check_token(body["token"])
        self.assertEqual(found.pk, AuthToken.objects.get().pk)

    def test_the_raw_token_is_not_stored_anywhere(self):
        body = self.post().json()
        self.assertNotEqual(AuthToken.objects.get().token_hash, body["token"])
        for entry in AuditEntry.objects.all():
            self.assertNotIn(body["token"], str(entry.new_value))

    def test_a_correct_login_clears_earlier_wrong_tries(self):
        self.post(password="wrong-password")
        self.assertEqual(self.failures(), 1)
        self.assertEqual(self.post().status_code, 200)
        self.assertEqual(self.failures(), 0)

    # ---- the door is open: no token is needed ----

    def test_a_bad_authorization_header_does_not_stop_login(self):
        self.client.credentials(HTTP_AUTHORIZATION="Bearer not-a-real-token")
        self.assertEqual(self.post().status_code, 200)

    # ---- other methods ----

    def test_get_is_not_allowed(self):
        self.assertEqual(self.client.get(URL).status_code, 405)

    # ---- 400: the request itself is bad ----

    def test_a_missing_field_gives_400_and_counts_no_wrong_try(self):
        for name in ("country", "phone", "password", "device_id"):
            with self.subTest(missing=name):
                response = self.post(without=[name])
                self.assertEqual(response.status_code, 400)
                self.assertIn("detail", response.json())
        self.assertEqual(self.failures(), 0)
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_a_field_that_is_not_text_gives_400(self):
        cases = [
            {"country": 255}, {"phone": 712345678}, {"phone": None},
            {"password": 123456}, {"password": ["a"]}, {"device_id": 7},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                self.assertEqual(self.post(**overrides).status_code, 400)
        self.assertEqual(self.failures(), 0)

    def test_an_empty_field_gives_400(self):
        for name in ("country", "phone", "password", "device_id"):
            with self.subTest(empty=name):
                self.assertEqual(self.post(**{name: ""}).status_code, 400)
        self.assertEqual(self.failures(), 0)

    def test_a_body_that_is_not_an_object_gives_400(self):
        response = self.client.post(URL, ["TZ", OWNER_PHONE], format="json")
        self.assertEqual(response.status_code, 400)

    def test_a_broken_json_body_gives_400(self):
        response = self.client.post(
            URL, data="{not json", content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        response = self.post(device_id="my-phone")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(), {"detail": "The device id must be a UUID."}
        )
        self.assertEqual(self.failures(), 0)

    def test_a_phone_number_with_a_country_code_gives_400(self):
        response = self.post(phone="+255712345678")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.failures(), 0)

    def test_a_country_that_is_not_available_gives_400(self):
        response = self.post(country="KE")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.failures(), 0)

    # ---- 401: who are you? ----

    def test_a_wrong_password_gives_401_and_counts_one_try(self):
        response = self.post(password="wrong-password")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json(),
            {"detail": "The phone number or password is not correct."},
        )
        self.assertEqual(self.failures(), 1)
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_an_unknown_number_gets_the_same_answer_as_a_wrong_password(self):
        wrong = self.post(password="wrong-password")
        unknown = self.post(phone=UNKNOWN_PHONE)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(unknown.json(), wrong.json())

    def test_an_inactive_person_gets_401(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        response = self.post()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_a_suspended_shop_gets_401(self):
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        response = self.post()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(AuthToken.objects.count(), 0)

    # ---- 403: I know you, but not this phone ----

    def test_a_deactivated_device_gives_403_and_no_token(self):
        gone = self.make_device("deactivated")
        response = self.post(device_id=str(gone.id))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_a_device_of_another_shop_gives_403_without_naming_the_shop(self):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        foreign = self.make_device("authorized", other_shop, other_owner)
        response = self.post(device_id=str(foreign.id))
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("Other Shop", response.content.decode())
        self.assertEqual(AuthToken.objects.count(), 0)

    def test_a_wrong_password_never_shows_anything_about_the_device(self):
        gone = self.make_device("deactivated")
        response = self.post(device_id=str(gone.id), password="wrong-password")
        self.assertEqual(response.status_code, 401)

    # ---- 429: too many wrong tries ----

    def test_the_fifth_wrong_try_locks_login_with_429_and_retry_after(self):
        codes = [self.post(password="wrong-password").status_code for _ in range(5)]
        self.assertEqual(codes, [401, 401, 401, 401, 429])

        response = self.post()  # even the correct password is refused now
        self.assertEqual(response.status_code, 429)
        self.assertEqual(
            response.json(), {"detail": "Too many wrong tries. Try again later."}
        )
        seconds = int(response.headers["Retry-After"])
        self.assertTrue(1 <= seconds <= 600)
        self.assertEqual(AuthToken.objects.count(), 0)

    # ---- secrets never come back ----

    def test_error_replies_never_contain_the_password_or_the_phone_number(self):
        responses = [
            self.post(password="wrong-secret-123"),
            self.post(phone="+255712345678", password="wrong-secret-123"),
            self.post(device_id="not-a-uuid", password="wrong-secret-123"),
        ]
        for response in responses:
            text = response.content.decode()
            for secret in ("wrong-secret-123", "712345678", "0712"):
                self.assertNotIn(secret, text)