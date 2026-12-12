"""Approve and reject a device (piece 2e-3)."""
from accounts.models import Business, Device, User
from accounts.pairing import issue_pairing_code
from accounts.test_api_devices import (
    LOGIN_URL, MANAGER_PHONE, OWNER_PHONE, PASSWORD, DeviceApiTestCase,
)
from audit.models import AuditEntry
from core.ids import new_uuid7


def approve_url(device_id):
    return f"/api/devices/{device_id}/approve/"


def reject_url(device_id):
    return f"/api/devices/{device_id}/reject/"


class ApprovalApiTestCase(DeviceApiTestCase):
    """The owner holds an authorized phone. A new phone is pending, with a code."""

    def setUp(self):
        super().setUp()
        self.pending = self.make_device("pending")
        self.code, _ = issue_pairing_code(
            actor=self.owner, device_id=self.pending.id
        )
        self.raw = self.log_in()  # the owner, on the authorized phone: full

    def pending_row(self):
        return Device.objects.get(pk=self.pending.pk)

    def approve(self, device_id=None, raw=None, **overrides):
        body = {"pairing_code": self.code, "password": PASSWORD}
        body.update(overrides)
        return self.call(
            "post", approve_url(device_id or self.pending.id), raw or self.raw, body
        )

    def reject(self, device_id=None, raw=None, reason="Not our phone"):
        return self.call(
            "post", reject_url(device_id or self.pending.id), raw or self.raw,
            {"reason": reason},
        )

    def assert_error(self, response, code, message=None):
        self.assertEqual(response.status_code, code)
        if message is not None:
            self.assertEqual(response.json(), {"detail": message})


class ApproveDeviceTests(ApprovalApiTestCase):
    # ---- 200 ----

    def test_the_owner_approves_a_pending_device(self):
        response = self.approve()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"device": {
                "id": str(self.pending.id), "name": "Phone",
                "platform": "android", "status": "authorized",
            }},
        )
        row = self.pending_row()
        self.assertEqual(row.status, "authorized")
        self.assertEqual(row.authorized_via, "owner_approval")
        self.assertEqual(row.authorized_by_id, self.owner.id)
        self.assertEqual(row.pairing_code_hash, "")

    def test_the_approved_phone_then_logs_in_with_full_access(self):
        self.approve()
        response = self.client.post(
            LOGIN_URL,
            {"country": "TZ", "phone": OWNER_PHONE, "password": PASSWORD,
             "device_id": str(self.pending.id)},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["access"], "full")

    def test_the_record_names_the_person_and_the_approving_phone(self):
        self.approve()
        entry = AuditEntry.objects.get(action="device.authorized")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.device_id, self.device.id)
        self.assertEqual(entry.target_id, self.pending.id)

    def test_the_body_cannot_choose_who_approves(self):
        response = self.approve(
            approving_device=str(new_uuid7()), actor=str(self.manager.id),
        )
        self.assertEqual(response.status_code, 200)
        entry = AuditEntry.objects.get(action="device.authorized")
        self.assertEqual(entry.actor_id, self.owner.id)
        self.assertEqual(entry.device_id, self.device.id)

    def test_the_password_never_comes_back_or_reaches_the_audit_trail(self):
        wrong = self.approve(password="wrong-secret-xyz")
        right = self.approve()
        for response in (wrong, right):
            self.assertNotIn("wrong-secret-xyz", response.content.decode())
            self.assertNotIn(PASSWORD, response.content.decode())
        for entry in AuditEntry.objects.all():
            text = f"{entry.new_value} {entry.previous_value} {entry.reason}"
            self.assertNotIn("wrong-secret-xyz", text)
            self.assertNotIn(PASSWORD, text)

    # ---- 403: wrong proof ----

    def test_a_wrong_pairing_code_gives_403_and_the_device_stays_pending(self):
        wrong = "000000" if self.code != "000000" else "111111"
        response = self.approve(pairing_code=wrong)
        self.assert_error(response, 403, "The pairing code is not right.")
        row = self.pending_row()
        self.assertEqual(row.status, "pending")
        self.assertEqual(row.pairing_attempts, 1)

    def test_five_wrong_codes_void_the_code_even_for_the_right_one(self):
        wrong = "000000" if self.code != "000000" else "111111"
        for _ in range(5):
            self.assertEqual(self.approve(pairing_code=wrong).status_code, 403)
        self.assert_error(self.approve(), 403, "The pairing code is not right.")
        self.assertEqual(self.pending_row().status, "pending")

    def test_a_wrong_password_gives_403_and_the_device_stays_pending(self):
        response = self.approve(password="wrong-password")
        self.assert_error(response, 403, "The password is not right.")
        self.assertEqual(self.pending_row().status, "pending")

    def test_too_many_wrong_passwords_give_429_with_retry_after(self):
        statuses = [
            self.approve(password="wrong-password").status_code for _ in range(10)
        ]
        self.assertIn(429, statuses)
        response = self.approve()  # even the right password is refused now
        self.assertEqual(response.status_code, 429)
        self.assertGreaterEqual(int(response.headers["Retry-After"]), 1)
        self.assertEqual(self.pending_row().status, "pending")

    # ---- 403: not allowed ----

    def test_a_manager_without_the_permission_gets_403(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.approve(raw=raw)
        self.assert_error(response, 403, "This request is not allowed.")
        row = self.pending_row()
        self.assertEqual(row.status, "pending")
        self.assertEqual(row.pairing_attempts, 0)

    def test_a_phone_with_setup_access_cannot_approve(self):
        raw = self.log_in(device_id=self.pending.id)  # the pending phone itself
        self.assertEqual(self.approve(raw=raw).status_code, 403)
        self.assertEqual(self.pending_row().status, "pending")

    # ---- 404: not a pending device of this shop ----

    def test_an_already_authorized_device_gives_404(self):
        response = self.approve(device_id=self.device.id)
        self.assert_error(response, 404, "This device cannot be handled.")

    def test_an_unknown_device_gives_404(self):
        response = self.approve(device_id=new_uuid7())
        self.assert_error(response, 404, "This device cannot be handled.")

    def test_a_pending_device_of_another_shop_gives_the_same_404(self):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        foreign = self.make_device("pending", other_shop, other_owner)
        response = self.approve(device_id=foreign.id)
        self.assert_error(response, 404, "This device cannot be handled.")
        self.assertNotIn("Other Shop", response.content.decode())

    # ---- 400 ----

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        response = self.call(
            "post", approve_url("my-phone"), self.raw,
            {"pairing_code": self.code, "password": PASSWORD},
        )
        self.assert_error(response, 400, "The device id must be a UUID.")

    def test_missing_or_bad_fields_give_400(self):
        cases = [
            {"password": PASSWORD},
            {"pairing_code": self.code},
            {"pairing_code": 123456, "password": PASSWORD},
            {"pairing_code": self.code, "password": 5},
            {"pairing_code": "", "password": PASSWORD},
            {"pairing_code": self.code, "password": ""},
        ]
        for body in cases:
            with self.subTest(body=body):
                response = self.call("post", approve_url(self.pending.id), self.raw, body)
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.pending_row().status, "pending")
        self.assertEqual(self.pending_row().pairing_attempts, 0)

    def test_a_body_that_is_not_an_object_gives_400(self):
        response = self.call("post", approve_url(self.pending.id), self.raw, ["a"])
        self.assertEqual(response.status_code, 400)

    # ---- 401 and methods ----

    def test_no_token_gives_401(self):
        response = self.call(
            "post", approve_url(self.pending.id), None,
            {"pairing_code": self.code, "password": PASSWORD},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.pending_row().status, "pending")

    def test_get_is_not_allowed(self):
        response = self.call("get", approve_url(self.pending.id), self.raw)
        self.assertEqual(response.status_code, 405)


class RejectDeviceTests(ApprovalApiTestCase):
    def test_the_owner_rejects_a_pending_device_with_a_reason(self):
        response = self.reject(reason="  Not our phone  ")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["device"]["status"], "deactivated")
        row = self.pending_row()
        self.assertEqual(row.status, "deactivated")
        self.assertEqual(row.deactivated_by_id, self.owner.id)
        self.assertEqual(row.pairing_code_hash, "")
        entry = AuditEntry.objects.get(action="device.rejected")
        self.assertEqual(entry.reason, "Not our phone")
        self.assertEqual(entry.device_id, self.device.id)

    def test_a_rejected_phone_cannot_log_in_and_cannot_be_approved_later(self):
        self.reject()
        response = self.client.post(
            LOGIN_URL,
            {"country": "TZ", "phone": OWNER_PHONE, "password": PASSWORD,
             "device_id": str(self.pending.id)},
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.approve().status_code, 404)

    def test_a_missing_or_bad_reason_gives_400(self):
        for reason in (None, 5, "", "   ", "x" * 501):
            with self.subTest(reason=reason):
                body = {} if reason is None else {"reason": reason}
                response = self.call(
                    "post", reject_url(self.pending.id), self.raw, body
                )
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.pending_row().status, "pending")

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        response = self.call(
            "post", reject_url("my-phone"), self.raw, {"reason": "x"}
        )
        self.assert_error(response, 400, "The device id must be a UUID.")

    def test_a_manager_without_the_permission_gets_403(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        self.assert_error(
            self.reject(raw=raw), 403, "This request is not allowed."
        )
        self.assertEqual(self.pending_row().status, "pending")

    def test_a_phone_with_setup_access_cannot_reject(self):
        raw = self.log_in(device_id=self.pending.id)
        self.assertEqual(self.reject(raw=raw).status_code, 403)
        self.assertEqual(self.pending_row().status, "pending")

    def test_a_device_that_is_not_pending_gives_404(self):
        self.assert_error(
            self.reject(device_id=self.device.id), 404,
            "This device cannot be handled.",
        )
        self.assertEqual(Device.objects.get(pk=self.device.pk).status, "authorized")

    def test_no_token_gives_401(self):
        response = self.call(
            "post", reject_url(self.pending.id), None, {"reason": "x"}
        )
        self.assertEqual(response.status_code, 401)

    def test_get_is_not_allowed(self):
        response = self.call("get", reject_url(self.pending.id), self.raw)
        self.assertEqual(response.status_code, 405)