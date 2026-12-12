"""Device endpoints (pieces 2e-1 onward)."""
from unittest import mock

from django.utils import timezone
from rest_framework.test import APITestCase

from accounts.device_services import DeviceActorNotAllowed
from accounts.models import Business, Device, User
from audit.models import AuditEntry
from core.ids import new_uuid7

LOGIN_URL = "/api/auth/login/"
REGISTER_URL = "/api/devices/register/"
PASSWORD = "a-long-correct-password"
OWNER_PHONE = "0712 345 678"
MANAGER_PHONE = "0713 345 678"


class DeviceApiTestCase(APITestCase):
    """Shared set-up: one shop, an owner, a manager, one authorized device."""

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

    def log_in(self, device_id=None, phone=OWNER_PHONE):
        """Log in through the real endpoint. Returns the raw token."""
        response = self.client.post(
            LOGIN_URL,
            {
                "country": "TZ",
                "phone": phone,
                "password": PASSWORD,
                "device_id": str(device_id or self.device.id),
            },
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        return response.json()["token"]

    def call(self, method, url, raw_token=None, body=None):
        """Send one request with the token (if any), then clear it."""
        if raw_token:
            self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {raw_token}")
        try:
            return getattr(self.client, method)(url, body, format="json")
        finally:
            self.client.credentials()


class RegisterDeviceTests(DeviceApiTestCase):
    def body(self, **overrides):
        body = {
            "device_id": str(new_uuid7()),
            "name": "Counter phone",
            "platform": "android",
        }
        body.update(overrides)
        return body

    def register(self, raw_token, **overrides):
        return self.call("post", REGISTER_URL, raw_token, self.body(**overrides))

    def registered_records(self):
        return AuditEntry.objects.filter(action="device.registered")

    # ---- 201 / 200 ----

    def test_a_new_phone_with_setup_access_registers_itself_as_pending(self):
        new_id = new_uuid7()
        raw = self.log_in(device_id=new_id)  # not registered yet: setup access
        response = self.register(raw, device_id=str(new_id))
        self.assertEqual(response.status_code, 201)
        self.assertEqual(
            response.json(),
            {"device": {
                "id": str(new_id), "name": "Counter phone",
                "platform": "android", "status": "pending",
            }},
        )
        row = Device.objects.get(pk=new_id)
        self.assertEqual(row.business_id, self.shop.id)
        self.assertEqual(row.registered_by_id, self.owner.id)
        self.assertEqual(row.status, "pending")
        self.assertEqual(self.registered_records().count(), 1)

    def test_a_manager_on_an_authorized_device_can_register_a_device(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.register(raw)
        self.assertEqual(response.status_code, 201)
        row = Device.objects.get(pk=response.json()["device"]["id"])
        self.assertEqual(row.registered_by_id, self.manager.id)

    def test_the_name_is_trimmed(self):
        raw = self.log_in()
        response = self.register(raw, name="  Counter phone  ")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["device"]["name"], "Counter phone")

    def test_a_retry_with_the_same_id_gives_200_and_writes_nothing_new(self):
        raw = self.log_in()
        body = self.body()
        first = self.call("post", REGISTER_URL, raw, body)
        second = self.call("post", REGISTER_URL, raw, body)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json(), first.json())
        self.assertEqual(Device.objects.filter(name="Counter phone").count(), 1)
        self.assertEqual(self.registered_records().count(), 1)

    # ---- 400 ----

    def test_a_missing_field_gives_400(self):
        raw = self.log_in()
        for name in ("device_id", "name", "platform"):
            with self.subTest(missing=name):
                body = self.body()
                del body[name]
                response = self.call("post", REGISTER_URL, raw, body)
                self.assertEqual(response.status_code, 400)
        self.assertEqual(Device.objects.count(), 1)

    def test_a_field_that_is_not_text_gives_400(self):
        raw = self.log_in()
        for overrides in ({"device_id": 7}, {"name": 5}, {"platform": None}):
            with self.subTest(overrides=overrides):
                self.assertEqual(self.register(raw, **overrides).status_code, 400)
        self.assertEqual(Device.objects.count(), 1)

    def test_a_body_that_is_not_an_object_gives_400(self):
        raw = self.log_in()
        response = self.call("post", REGISTER_URL, raw, ["a", "b"])
        self.assertEqual(response.status_code, 400)

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        raw = self.log_in()
        response = self.register(raw, device_id="my-phone")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"detail": "The device id must be a UUID."})

    def test_a_bad_name_gives_400(self):
        raw = self.log_in()
        for name in ("", "   ", "x" * 101):
            with self.subTest(name=name):
                self.assertEqual(self.register(raw, name=name).status_code, 400)
        self.assertEqual(Device.objects.count(), 1)

    def test_a_platform_that_is_not_known_gives_400(self):
        raw = self.log_in()
        response = self.register(raw, platform="ios")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(Device.objects.count(), 1)

    # ---- 401 ----

    def test_no_token_gives_401(self):
        response = self.call("post", REGISTER_URL, None, self.body())
        self.assertEqual(response.status_code, 401)
        self.assertEqual(Device.objects.count(), 1)

    def test_a_wrong_token_gives_401(self):
        response = self.call("post", REGISTER_URL, "not-a-real-token", self.body())
        self.assertEqual(response.status_code, 401)

    def test_a_deactivated_device_cannot_use_its_old_token_to_register(self):
        raw = self.log_in()
        Device.objects.filter(pk=self.device.pk).update(
            status="deactivated", deactivated_at=self.now,
        )
        self.assertEqual(self.register(raw).status_code, 401)
        self.assertEqual(Device.objects.count(), 1)

    # ---- 403 ----

    def test_a_person_the_service_refuses_gets_403(self):
        raw = self.log_in()
        refusal = DeviceActorNotAllowed("Only an active user may register.")
        with mock.patch(
            "accounts.device_views.register_device", side_effect=refusal
        ):
            response = self.register(raw)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(), {"detail": "Only an active user may register."}
        )

    # ---- 409 ----

    def test_a_device_id_of_another_shop_gives_409_without_naming_the_shop(self):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        foreign = self.make_device("authorized", other_shop, other_owner)
        raw = self.log_in()
        response = self.register(raw, device_id=str(foreign.id))
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json(), {"detail": "This device id cannot be used."})
        self.assertNotIn("Other Shop", response.content.decode())
        self.assertEqual(self.registered_records().count(), 0)

    # ---- other methods ----

    def test_get_is_not_allowed(self):
        raw = self.log_in()
        self.assertEqual(self.call("get", REGISTER_URL, raw).status_code, 405)