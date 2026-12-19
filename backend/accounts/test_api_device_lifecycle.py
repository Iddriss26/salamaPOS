"""Deactivate and reactivate a device (piece 2e-4)."""
from accounts.models import Business, Device, User
from accounts.test_api_devices import (
    LOGIN_URL, MANAGER_PHONE, OWNER_PHONE, PASSWORD, DeviceApiTestCase,
)
from audit.models import AuditEntry
from core.ids import new_uuid7


def deactivate_url(device_id):
    return f"/api/devices/{device_id}/deactivate/"


def reactivate_url(device_id):
    return f"/api/devices/{device_id}/reactivate/"


class LifecycleApiTestCase(DeviceApiTestCase):
    """The owner is on the authorized phone (self.device) and has full access."""

    def setUp(self):
        super().setUp()
        self.raw = self.log_in()

    def make_once_authorized_but_off(self):
        """A device that was authorized once and is now deactivated."""
        return Device.objects.create(
            business=self.shop, name="Old phone", platform="android",
            registered_by=self.owner, status="deactivated",
            authorized_at=self.now, authorized_via="owner_approval",
            deactivated_at=self.now,
        )

    def row(self, device):
        return Device.objects.get(pk=device.pk)

    def other_shop_device(self, status):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        return self.make_device(status, other_shop, other_owner)

    def assert_error(self, response, code, message=None):
        self.assertEqual(response.status_code, code)
        if message is not None:
            self.assertEqual(response.json(), {"detail": message})


class DeactivateDeviceTests(LifecycleApiTestCase):
    def setUp(self):
        super().setUp()
        self.target = self.make_device("authorized")

    def deactivate(self, device_id=None, raw=None, **overrides):
        body = {"password": PASSWORD}
        body.update(overrides)
        return self.call(
            "post", deactivate_url(device_id or self.target.id),
            raw or self.raw, body,
        )

    # ---- 200 ----

    def test_the_owner_deactivates_another_authorized_device(self):
        response = self.deactivate(reason="  Phone was lost  ")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"device": {
                "id": str(self.target.id), "name": "Phone",
                "platform": "android", "status": "deactivated",
            }},
        )
        row = self.row(self.target)
        self.assertEqual(row.status, "deactivated")
        self.assertEqual(row.deactivated_by_id, self.owner.id)
        self.assertIsNotNone(row.deactivated_at)
        entry = AuditEntry.objects.get(action="device.deactivated")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.device_id, self.device.id)
        self.assertEqual(entry.target_id, self.target.id)
        self.assertEqual(entry.reason, "Phone was lost")
        self.assertEqual(entry.outcome, "success")

    def test_the_reason_is_optional(self):
        self.assertEqual(self.deactivate().status_code, 200)
        entry = AuditEntry.objects.get(action="device.deactivated")
        self.assertEqual(entry.reason, "")

    def test_a_null_reason_is_the_same_as_no_reason(self):
        self.assertEqual(self.deactivate(reason=None).status_code, 200)

    def test_the_old_token_of_a_deactivated_phone_stops_working_at_once(self):
        old_token = self.log_in(device_id=self.target.id)
        self.assertEqual(self.deactivate().status_code, 200)
        response = self.call("post", "/api/auth/logout/", old_token)
        self.assertEqual(response.status_code, 401)

    def test_a_deactivated_phone_cannot_log_in_again(self):
        self.deactivate()
        response = self.client.post(
            LOGIN_URL,
            {"country": "TZ", "phone": OWNER_PHONE, "password": PASSWORD,
             "device_id": str(self.target.id)},
            format="json",
        )
        self.assertEqual(response.status_code, 403)

    def test_the_owner_may_deactivate_their_own_phone_if_another_remains(self):
        response = self.deactivate(device_id=self.device.id)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.row(self.device).status, "deactivated")

    def test_the_body_cannot_choose_who_approves(self):
        response = self.deactivate(
            approving_device=str(new_uuid7()), actor=str(self.manager.id),
        )
        self.assertEqual(response.status_code, 200)
        entry = AuditEntry.objects.get(action="device.deactivated")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.device_id, self.device.id)

    def test_the_password_never_comes_back_or_reaches_the_audit_trail(self):
        wrong = self.deactivate(password="wrong-secret-xyz")
        right = self.deactivate()
        for response in (wrong, right):
            self.assertNotIn("wrong-secret-xyz", response.content.decode())
            self.assertNotIn(PASSWORD, response.content.decode())
        for entry in AuditEntry.objects.all():
            text = f"{entry.new_value} {entry.previous_value} {entry.reason}"
            self.assertNotIn("wrong-secret-xyz", text)
            self.assertNotIn(PASSWORD, text)

    # ---- 409: the last authorized device ----

    def test_the_last_authorized_device_cannot_be_deactivated(self):
        self.deactivate()  # now self.device is the only one left
        response = self.deactivate(device_id=self.device.id)
        self.assert_error(
            response, 409, "The shop must keep one authorized device."
        )
        self.assertEqual(self.row(self.device).status, "authorized")
        denied = AuditEntry.objects.get(
            action="device.deactivated", outcome="denied"
        )
        self.assertEqual(denied.new_value, {"refusal": "last_authorized_device"})

    # ---- 403 and 429 ----

    def test_a_wrong_password_gives_403_and_the_device_stays_on(self):
        response = self.deactivate(password="wrong-password")
        self.assert_error(response, 403, "The password is not right.")
        self.assertEqual(self.row(self.target).status, "authorized")

    def test_too_many_wrong_passwords_give_429_with_retry_after(self):
        statuses = [
            self.deactivate(password="wrong-password").status_code
            for _ in range(10)
        ]
        self.assertIn(429, statuses)
        response = self.deactivate()  # even the right password is refused now
        self.assertEqual(response.status_code, 429)
        self.assertGreaterEqual(int(response.headers["Retry-After"]), 1)
        self.assertEqual(self.row(self.target).status, "authorized")

    def test_a_manager_without_the_permission_gets_403(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.deactivate(raw=raw)
        self.assert_error(response, 403, "This request is not allowed.")
        self.assertEqual(self.row(self.target).status, "authorized")

    def test_a_phone_with_setup_access_cannot_deactivate(self):
        pending = self.make_device("pending")
        raw = self.log_in(device_id=pending.id)
        self.assertEqual(self.deactivate(raw=raw).status_code, 403)
        self.assertEqual(self.row(self.target).status, "authorized")

    # ---- 404: not an authorized device of this shop ----

    def test_a_device_that_is_not_authorized_gives_404(self):
        for status in ("pending", "deactivated"):
            with self.subTest(status=status):
                device = self.make_device(status)
                response = self.deactivate(device_id=device.id)
                self.assert_error(response, 404, "This device cannot be handled.")

    def test_an_unknown_device_gives_404(self):
        response = self.deactivate(device_id=new_uuid7())
        self.assert_error(response, 404, "This device cannot be handled.")

    def test_an_authorized_device_of_another_shop_gives_the_same_404(self):
        foreign = self.other_shop_device("authorized")
        response = self.deactivate(device_id=foreign.id)
        self.assert_error(response, 404, "This device cannot be handled.")
        self.assertNotIn("Other Shop", response.content.decode())
        self.assertEqual(self.row(foreign).status, "authorized")

    # ---- 400 ----

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        response = self.call(
            "post", deactivate_url("my-phone"), self.raw, {"password": PASSWORD}
        )
        self.assert_error(response, 400, "The device id must be a UUID.")

    def test_a_missing_or_bad_password_gives_400(self):
        for body in ({}, {"password": 5}, {"password": ""}, {"password": None}):
            with self.subTest(body=body):
                response = self.call(
                    "post", deactivate_url(self.target.id), self.raw, body
                )
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.row(self.target).status, "authorized")

    def test_a_bad_reason_gives_400_and_counts_as_no_wrong_password(self):
        for reason in (5, "x" * 501):
            with self.subTest(reason=reason):
                response = self.deactivate(reason=reason)
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.row(self.target).status, "authorized")
        self.assertEqual(User.objects.get(pk=self.owner.pk).password_check_failures, 0)

    def test_a_body_that_is_not_an_object_gives_400(self):
        response = self.call("post", deactivate_url(self.target.id), self.raw, ["a"])
        self.assertEqual(response.status_code, 400)

    # ---- 401 and methods ----

    def test_no_token_gives_401(self):
        response = self.call(
            "post", deactivate_url(self.target.id), None, {"password": PASSWORD}
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.row(self.target).status, "authorized")

    def test_get_is_not_allowed(self):
        response = self.call("get", deactivate_url(self.target.id), self.raw)
        self.assertEqual(response.status_code, 405)


class ReactivateDeviceTests(LifecycleApiTestCase):
    def setUp(self):
        super().setUp()
        self.target = self.make_once_authorized_but_off()

    def reactivate(self, device_id=None, raw=None, **overrides):
        body = {"password": PASSWORD, "reason": "Found the phone"}
        body.update(overrides)
        return self.call(
            "post", reactivate_url(device_id or self.target.id),
            raw or self.raw, body,
        )

    # ---- 200 ----

    def test_the_owner_reactivates_a_deactivated_device(self):
        response = self.reactivate(reason="  Found the phone  ")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"device": {
                "id": str(self.target.id), "name": "Old phone",
                "platform": "android", "status": "authorized",
            }},
        )
        row = self.row(self.target)
        self.assertEqual(row.status, "authorized")
        self.assertIsNone(row.deactivated_at)
        self.assertIsNone(row.deactivated_by_id)
        entry = AuditEntry.objects.get(action="device.reactivated")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.device_id, self.device.id)
        self.assertEqual(entry.target_id, self.target.id)
        self.assertEqual(entry.reason, "Found the phone")

    def test_the_original_authorization_facts_are_kept(self):
        before = self.row(self.target)
        self.reactivate()
        after = self.row(self.target)
        self.assertEqual(after.authorized_at, before.authorized_at)
        self.assertEqual(after.authorized_via, before.authorized_via)
        self.assertEqual(after.authorized_by_id, before.authorized_by_id)

    def test_the_reactivated_phone_logs_in_with_full_access(self):
        self.reactivate()
        response = self.client.post(
            LOGIN_URL,
            {"country": "TZ", "phone": OWNER_PHONE, "password": PASSWORD,
             "device_id": str(self.target.id)},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["access"], "full")

    def test_the_password_never_comes_back_or_reaches_the_audit_trail(self):
        wrong = self.reactivate(password="wrong-secret-xyz")
        right = self.reactivate()
        for response in (wrong, right):
            self.assertNotIn("wrong-secret-xyz", response.content.decode())
            self.assertNotIn(PASSWORD, response.content.decode())
        for entry in AuditEntry.objects.all():
            text = f"{entry.new_value} {entry.previous_value} {entry.reason}"
            self.assertNotIn("wrong-secret-xyz", text)
            self.assertNotIn(PASSWORD, text)

    # ---- 403 and 429 ----

    def test_a_wrong_password_gives_403_and_the_device_stays_off(self):
        response = self.reactivate(password="wrong-password")
        self.assert_error(response, 403, "The password is not right.")
        self.assertEqual(self.row(self.target).status, "deactivated")

    def test_too_many_wrong_passwords_give_429_with_retry_after(self):
        statuses = [
            self.reactivate(password="wrong-password").status_code
            for _ in range(10)
        ]
        self.assertIn(429, statuses)
        response = self.reactivate()
        self.assertEqual(response.status_code, 429)
        self.assertGreaterEqual(int(response.headers["Retry-After"]), 1)
        self.assertEqual(self.row(self.target).status, "deactivated")

    def test_a_manager_without_the_permission_gets_403(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.reactivate(raw=raw)
        self.assert_error(response, 403, "This request is not allowed.")
        self.assertEqual(self.row(self.target).status, "deactivated")

    def test_a_phone_with_setup_access_cannot_reactivate(self):
        pending = self.make_device("pending")
        raw = self.log_in(device_id=pending.id)
        self.assertEqual(self.reactivate(raw=raw).status_code, 403)
        self.assertEqual(self.row(self.target).status, "deactivated")

    # ---- 404 ----

    def test_a_rejected_device_can_never_be_reactivated(self):
        rejected = self.make_device("deactivated")  # never authorized
        response = self.reactivate(device_id=rejected.id)
        self.assert_error(response, 404, "This device cannot be handled.")
        self.assertEqual(self.row(rejected).status, "deactivated")

    def test_a_device_that_is_not_deactivated_gives_404(self):
        for device in (self.device, self.make_device("pending")):
            with self.subTest(status=device.status):
                response = self.reactivate(device_id=device.id)
                self.assert_error(response, 404, "This device cannot be handled.")

    def test_an_unknown_device_gives_404(self):
        response = self.reactivate(device_id=new_uuid7())
        self.assert_error(response, 404, "This device cannot be handled.")

    def test_a_deactivated_device_of_another_shop_gives_the_same_404(self):
        foreign = self.other_shop_device("deactivated")
        response = self.reactivate(device_id=foreign.id)
        self.assert_error(response, 404, "This device cannot be handled.")
        self.assertNotIn("Other Shop", response.content.decode())

    # ---- 400 ----

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        response = self.call(
            "post", reactivate_url("my-phone"), self.raw,
            {"password": PASSWORD, "reason": "x"},
        )
        self.assert_error(response, 400, "The device id must be a UUID.")

    def test_a_missing_or_wrong_type_of_field_gives_400(self):
        cases = [
            {"reason": "x"},
            {"password": PASSWORD},
            {"password": 5, "reason": "x"},
            {"password": PASSWORD, "reason": 5},
            {"password": "", "reason": "x"},
        ]
        for body in cases:
            with self.subTest(body=body):
                response = self.call(
                    "post", reactivate_url(self.target.id), self.raw, body
                )
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.row(self.target).status, "deactivated")

    def test_an_empty_or_too_long_reason_gives_400_and_counts_nothing(self):
        for reason in ("", "   ", "x" * 501):
            with self.subTest(reason=reason):
                response = self.reactivate(reason=reason)
                self.assert_error(
                    response, 400, "The reason must be 1 to 500 characters."
                )
        self.assertEqual(self.row(self.target).status, "deactivated")
        self.assertEqual(User.objects.get(pk=self.owner.pk).password_check_failures, 0)

    def test_a_body_that_is_not_an_object_gives_400(self):
        response = self.call("post", reactivate_url(self.target.id), self.raw, ["a"])
        self.assertEqual(response.status_code, 400)

    # ---- 401 and methods ----

    def test_no_token_gives_401(self):
        response = self.call(
            "post", reactivate_url(self.target.id), None,
            {"password": PASSWORD, "reason": "x"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.row(self.target).status, "deactivated")

    def test_get_is_not_allowed(self):
        response = self.call("get", reactivate_url(self.target.id), self.raw)
        self.assertEqual(response.status_code, 405)