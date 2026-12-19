"""List devices and view one device (piece 2e-5)."""
from accounts.models import Business, Device, User
from accounts.test_api_devices import (
    MANAGER_PHONE, OWNER_PHONE, PASSWORD, DeviceApiTestCase,
)
from core.ids import new_uuid7

LIST_URL = "/api/devices/"


def detail_url(device_id):
    return f"/api/devices/{device_id}/"


SAFE_KEYS = {
    "id", "name", "platform", "status", "authorized_via",
    "authorized_at", "deactivated_at", "created_at",
}


class DeviceViewApiTestCase(DeviceApiTestCase):
    """The owner is on the authorized phone (self.device) and has full access."""

    def setUp(self):
        super().setUp()
        self.raw = self.log_in()

    def other_shop_device(self, status="authorized"):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        return self.make_device(status, other_shop, other_owner)


class DeviceListTests(DeviceViewApiTestCase):
    def test_the_owner_sees_every_device_of_the_shop(self):
        pending = self.make_device("pending")
        off = self.make_device("deactivated")
        response = self.call("get", LIST_URL, self.raw)
        self.assertEqual(response.status_code, 200)
        ids = {d["id"] for d in response.json()["devices"]}
        self.assertEqual(ids, {str(self.device.id), str(pending.id), str(off.id)})

    def test_each_device_shows_only_the_safe_fields(self):
        self.make_device("pending")
        response = self.call("get", LIST_URL, self.raw)
        for device in response.json()["devices"]:
            self.assertEqual(set(device), SAFE_KEYS)

    def test_pairing_code_details_never_appear(self):
        from accounts.pairing import issue_pairing_code
        pending = self.make_device("pending")
        code, _ = issue_pairing_code(actor=self.owner, device_id=pending.id)
        response = self.call("get", LIST_URL, self.raw)
        text = response.content.decode()
        self.assertNotIn("pairing", text)
        self.assertNotIn(code, text)

    def test_the_newest_device_comes_first(self):
        second = self.make_device("pending")
        third = self.make_device("pending")
        response = self.call("get", LIST_URL, self.raw)
        ids = [d["id"] for d in response.json()["devices"]]
        self.assertEqual(
            ids, [str(third.id), str(second.id), str(self.device.id)]
        )

    def test_devices_of_another_shop_are_never_listed(self):
        foreign = self.other_shop_device()
        response = self.call("get", LIST_URL, self.raw)
        text = response.content.decode()
        self.assertNotIn(str(foreign.id), text)
        self.assertNotIn("Other Shop", text)

    def test_a_manager_gets_403(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.call("get", LIST_URL, raw)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"detail": "This request is not allowed."})

    def test_a_phone_with_setup_access_gets_403(self):
        pending = self.make_device("pending")
        raw = self.log_in(device_id=pending.id)
        self.assertEqual(self.call("get", LIST_URL, raw).status_code, 403)

    def test_no_token_gives_401(self):
        self.assertEqual(self.call("get", LIST_URL).status_code, 401)

    def test_post_is_not_allowed(self):
        self.assertEqual(self.call("post", LIST_URL, self.raw, {}).status_code, 405)


class DeviceDetailTests(DeviceViewApiTestCase):
    # ---- the owner looking at any device of the shop ----

    def test_the_owner_views_a_device_of_the_shop(self):
        pending = self.make_device("pending")
        response = self.call("get", detail_url(pending.id), self.raw)
        self.assertEqual(response.status_code, 200)
        body = response.json()["device"]
        self.assertEqual(set(body), SAFE_KEYS)
        self.assertEqual(body["id"], str(pending.id))
        self.assertEqual(body["status"], "pending")

    def test_the_owner_sees_the_status_of_a_deactivated_device(self):
        off = self.make_device("deactivated")
        body = self.call("get", detail_url(off.id), self.raw).json()["device"]
        self.assertEqual(body["status"], "deactivated")
        self.assertIsNotNone(body["deactivated_at"])

    def test_pairing_code_details_never_appear(self):
        from accounts.pairing import issue_pairing_code
        pending = self.make_device("pending")
        code, _ = issue_pairing_code(actor=self.owner, device_id=pending.id)
        text = self.call("get", detail_url(pending.id), self.raw).content.decode()
        self.assertNotIn("pairing", text)
        self.assertNotIn(code, text)

    # ---- a phone looking at itself ----

    def test_a_pending_phone_can_check_its_own_status(self):
        pending = self.make_device("pending")
        raw = self.log_in(device_id=pending.id)  # setup access
        response = self.call("get", detail_url(pending.id), raw)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["device"]["status"], "pending")

    def test_a_pending_phone_sees_the_change_after_approval(self):
        from accounts.pairing import issue_pairing_code
        from accounts.device_approval import approve_device
        pending = self.make_device("pending")
        raw = self.log_in(device_id=pending.id)
        code, _ = issue_pairing_code(actor=self.owner, device_id=pending.id)
        approve_device(
            actor=self.owner, approving_device=self.device, device_id=pending.id,
            pairing_code=code, password=PASSWORD,
        )
        body = self.call("get", detail_url(pending.id), raw).json()["device"]
        self.assertEqual(body["status"], "authorized")
        self.assertEqual(body["authorized_via"], "owner_approval")

    def test_a_manager_may_look_at_the_phone_they_are_using(self):
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.call("get", detail_url(self.device.id), raw)
        self.assertEqual(response.status_code, 200)

    # ---- 404: one answer for everything else ----

    def test_a_manager_cannot_look_at_another_device(self):
        other = self.make_device("pending")
        raw = self.log_in(phone=MANAGER_PHONE)
        response = self.call("get", detail_url(other.id), raw)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json(), {"detail": "This device cannot be found."})

    def test_a_pending_phone_cannot_look_at_another_device(self):
        pending = self.make_device("pending")
        raw = self.log_in(device_id=pending.id)
        response = self.call("get", detail_url(self.device.id), raw)
        self.assertEqual(response.status_code, 404)

    def test_an_unknown_device_gives_the_same_404(self):
        response = self.call("get", detail_url(new_uuid7()), self.raw)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json(), {"detail": "This device cannot be found."})

    def test_a_device_of_another_shop_gives_the_same_404(self):
        foreign = self.other_shop_device()
        response = self.call("get", detail_url(foreign.id), self.raw)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json(), {"detail": "This device cannot be found."})
        self.assertNotIn("Other Shop", response.content.decode())

    def test_a_phone_not_registered_yet_gets_404_for_itself(self):
        new_id = new_uuid7()
        raw = self.log_in(device_id=new_id)  # setup access, no Device row yet
        self.assertEqual(self.call("get", detail_url(new_id), raw).status_code, 404)

    # ---- 400, 401, methods ----

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        response = self.call("get", detail_url("my-phone"), self.raw)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"detail": "The device id must be a UUID."})

    def test_no_token_gives_401(self):
        response = self.call("get", detail_url(self.device.id))
        self.assertEqual(response.status_code, 401)

    def test_a_deactivated_phone_token_gives_401(self):
        other = self.make_device("authorized")
        raw = self.log_in(device_id=other.id)
        Device.objects.filter(pk=other.pk).update(
            status="deactivated", deactivated_at=self.now
        )
        self.assertEqual(self.call("get", detail_url(other.id), raw).status_code, 401)

    def test_post_is_not_allowed(self):
        response = self.call("post", detail_url(self.device.id), self.raw, {})
        self.assertEqual(response.status_code, 405)