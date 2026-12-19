"""Create a manager: POST /api/users/ (Phase 1.3, piece 1)."""
from accounts.access import has_permission
from accounts.models import Business, PermissionGrant, User
from accounts.test_api_devices import (
    LOGIN_URL, MANAGER_PHONE, OWNER_PHONE, PASSWORD, DeviceApiTestCase,
)
from audit.models import AuditEntry

USERS_URL = "/api/users/"
NEW_PHONE = "0714 345 678"
NEW_PASSWORD = "first-password-for-juma"


class CreateUserApiTestCase(DeviceApiTestCase):
    """The owner is on the authorized phone (self.device) and has full access."""

    def setUp(self):
        super().setUp()
        self.raw = self.log_in()

    def body(self, **overrides):
        body = {
            "country": "TZ", "phone": NEW_PHONE, "full_name": "Juma Ali",
            "manager_password": NEW_PASSWORD, "owner_password": PASSWORD,
        }
        body.update(overrides)
        return body

    def create(self, raw=None, **overrides):
        return self.call("post", USERS_URL, raw or self.raw, self.body(**overrides))

    def assert_error(self, response, code, message=None):
        self.assertEqual(response.status_code, code)
        if message is not None:
            self.assertEqual(response.json(), {"detail": message})

    def new_user(self):
        return User.objects.filter(phone_number="+255714345678").first()


class CreateUserSuccessTests(CreateUserApiTestCase):
    def test_the_owner_creates_a_manager(self):
        response = self.create()
        self.assertEqual(response.status_code, 201)
        user = self.new_user()
        self.assertEqual(
            response.json(),
            {"user": {
                "id": str(user.id), "full_name": "Juma Ali",
                "phone": "0714 345 678", "role": "manager", "is_active": True,
            }},
        )
        self.assertEqual(user.business_id, self.shop.id)
        self.assertEqual(user.role, "manager")

    def test_the_new_manager_can_log_in_with_the_first_password(self):
        self.create()
        response = self.client.post(
            LOGIN_URL,
            {"country": "TZ", "phone": NEW_PHONE, "password": NEW_PASSWORD,
             "device_id": str(self.device.id)},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["user"]["role"], "manager")
        self.assertEqual(response.json()["access"], "full")

    def test_the_new_manager_starts_with_no_permissions(self):
        self.create()
        user = self.new_user()
        self.assertFalse(PermissionGrant.objects.filter(user=user).exists())
        self.assertFalse(has_permission(user, "sales.create"))
        self.assertFalse(has_permission(user, "products.view"))

    def test_the_new_manager_cannot_create_another_manager(self):
        self.create()
        response = self.client.post(
            LOGIN_URL,
            {"country": "TZ", "phone": NEW_PHONE, "password": NEW_PASSWORD,
             "device_id": str(self.device.id)},
            format="json",
        )
        manager_token = response.json()["token"]
        again = self.create(
            raw=manager_token, phone="0715 345 678", full_name="Neema"
        )
        self.assert_error(again, 403, "This request is not allowed.")

    def test_the_body_cannot_choose_the_shop_the_role_or_the_actor(self):
        other_shop = Business.objects.create(name="Other Shop")
        response = self.create(
            business=str(other_shop.id), role="owner", is_superuser=True,
            is_staff=True, actor=str(self.manager.id), approving_device="x",
        )
        self.assertEqual(response.status_code, 201)
        user = self.new_user()
        self.assertEqual(user.business_id, self.shop.id)
        self.assertEqual(user.role, "manager")
        self.assertFalse(user.is_superuser)
        self.assertFalse(user.is_staff)
        entry = AuditEntry.objects.get(action="user.created")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.device_id, self.device.id)

    def test_the_audit_record_names_the_owner_and_never_holds_secrets(self):
        self.create()
        wrong = self.create(
            phone="0715 345 678", owner_password="wrong-secret-xyz"
        )
        entry = AuditEntry.objects.get(action="user.created")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.new_value, {"role": "manager"})
        self.assertEqual(wrong.status_code, 403)
        for e in AuditEntry.objects.all():
            text = f"{e.new_value} {e.previous_value} {e.reason}"
            for secret in (NEW_PASSWORD, PASSWORD, "wrong-secret-xyz", "714345678"):
                self.assertNotIn(secret, text)

    def test_no_password_ever_comes_back_in_a_reply(self):
        for response in (
            self.create(),
            self.create(owner_password="wrong-secret-xyz"),
            self.create(manager_password="12345678"),
        ):
            text = response.content.decode()
            for secret in (NEW_PASSWORD, PASSWORD, "wrong-secret-xyz"):
                self.assertNotIn(secret, text)


class CreateUserRefusalTests(CreateUserApiTestCase):
    def test_a_wrong_owner_password_gives_403_and_creates_nothing(self):
        response = self.create(owner_password="wrong-password")
        self.assert_error(response, 403, "The password is not right.")
        self.assertIsNone(self.new_user())
        self.assertEqual(
            User.objects.get(pk=self.owner.pk).password_check_failures, 1
        )

    def test_too_many_wrong_passwords_give_429_with_retry_after(self):
        statuses = [
            self.create(owner_password="wrong-password").status_code
            for _ in range(10)
        ]
        self.assertIn(429, statuses)
        response = self.create()  # even the right password is refused now
        self.assertEqual(response.status_code, 429)
        self.assertGreaterEqual(int(response.headers["Retry-After"]), 1)
        self.assertIsNone(self.new_user())

    def test_a_manager_without_the_permission_gets_403(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.create(raw=raw)
        self.assert_error(response, 403, "This request is not allowed.")
        self.assertIsNone(self.new_user())

    def test_a_phone_with_setup_access_gets_403(self):
        pending = self.make_device("pending")
        raw = self.log_in(device_id=pending.id)
        self.assertEqual(self.create(raw=raw).status_code, 403)
        self.assertIsNone(self.new_user())

    def test_a_phone_number_that_is_taken_gives_409(self):
        response = self.create(phone=MANAGER_PHONE)
        self.assert_error(response, 409, "This phone number cannot be used.")
        self.assertEqual(User.objects.count(), 2)

    def test_a_phone_number_of_another_shop_gives_the_same_409(self):
        other_shop = Business.objects.create(name="Other Shop")
        User.objects.create_user(
            "0718 345 678", PASSWORD, full_name="Other",
            business=other_shop, role="owner",
        )
        response = self.create(phone="0718 345 678")
        self.assert_error(response, 409, "This phone number cannot be used.")
        self.assertNotIn("Other", response.content.decode())


class CreateUserBadRequestTests(CreateUserApiTestCase):
    def test_missing_or_wrong_type_of_fields_give_400(self):
        fields = (
            "country", "phone", "full_name", "manager_password", "owner_password"
        )
        for field in fields:
            for bad in (None, 5, "", ["x"]):
                with self.subTest(field=field, value=bad):
                    response = self.create(**{field: bad})
                    self.assertEqual(response.status_code, 400)
            body = self.body()
            del body[field]
            response = self.call("post", USERS_URL, self.raw, body)
            self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.new_user())

    def test_a_body_that_is_not_an_object_gives_400(self):
        response = self.call("post", USERS_URL, self.raw, ["a"])
        self.assertEqual(response.status_code, 400)

    def test_a_bad_phone_number_gives_400_and_counts_no_wrong_try(self):
        for phone in ("abc", "12345", "+255714345678"):
            with self.subTest(phone=phone):
                self.assertEqual(self.create(phone=phone).status_code, 400)
        response = self.create(country="KE")
        self.assert_error(response, 400, "This country is not available yet.")
        self.assertEqual(
            User.objects.get(pk=self.owner.pk).password_check_failures, 0
        )

    def test_a_bad_name_gives_400(self):
        for name in ("   ", "x" * 151):
            with self.subTest(name=name):
                response = self.create(full_name=name)
                self.assert_error(
                    response, 400, "The name must be 1 to 150 characters."
                )

    def test_a_weak_first_password_gives_400_and_counts_no_wrong_try(self):
        for password in ("short1", "12345678", "qwerty123"):
            with self.subTest(password=password):
                response = self.create(manager_password=password)
                self.assertEqual(response.status_code, 400)
                self.assertNotIn(password, response.content.decode())
        self.assertIsNone(self.new_user())
        self.assertEqual(
            User.objects.get(pk=self.owner.pk).password_check_failures, 0
        )

    def test_a_too_short_password_explains_why(self):
        response = self.create(manager_password="short1")
        self.assertIn("too short", response.json()["detail"])


class CreateUserAccessTests(CreateUserApiTestCase):
    def test_no_token_gives_401(self):
        response = self.call("post", USERS_URL, None, self.body())
        self.assertEqual(response.status_code, 401)
        self.assertIsNone(self.new_user())

    def test_get_is_not_allowed(self):
        self.assertEqual(self.call("get", USERS_URL, self.raw).status_code, 405)