"""The pairing-code endpoint: POST /api/devices/<id>/pairing-code/ (piece 2e-2)."""
from datetime import timedelta

from django.utils import timezone

from accounts.models import Business, Device, User
from accounts.pairing import check_pairing_code
from accounts.test_api_devices import DeviceApiTestCase
from audit.models import AuditEntry
from core.ids import new_uuid7


def url_for(device_id):
    return f"/api/devices/{device_id}/pairing-code/"


class PairingCodeTests(DeviceApiTestCase):
    def setUp(self):
        super().setUp()
        # A pending device registered by the owner. The owner logs in on it
        # and gets setup access, like a new phone would.
        self.pending = self.make_device("pending")
        self.raw = self.log_in(device_id=self.pending.id)

    def ask(self, device_id=None, raw=None):
        return self.call("post", url_for(device_id or self.pending.id), raw or self.raw)

    # ---- 200 ----

    def test_a_pending_phone_gets_its_code_and_expiry(self):
        response = self.ask()
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(set(body), {"pairing_code", "expires_at"})
        self.assertRegex(body["pairing_code"], r"^[0-9]{6}$")
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_the_code_really_works_and_a_wrong_one_does_not(self):
        code = self.ask().json()["pairing_code"]
        wrong = "000000" if code != "000000" else "111111"
        self.assertTrue(check_pairing_code(
            business_id=self.shop.id, device_id=self.pending.id, code=code))
        self.assertFalse(check_pairing_code(
            business_id=self.shop.id, device_id=self.pending.id, code=wrong))

    def test_the_code_lasts_about_ten_minutes(self):
        before = timezone.now()
        self.ask()
        row = Device.objects.get(pk=self.pending.pk)
        left = row.pairing_code_expires_at - before
        self.assertTrue(timedelta(minutes=9) < left <= timedelta(minutes=10, seconds=5))

    def test_the_code_itself_is_never_stored(self):
        code = self.ask().json()["pairing_code"]
        row = Device.objects.get(pk=self.pending.pk)
        self.assertNotEqual(row.pairing_code_hash, code)
        self.assertEqual(len(row.pairing_code_hash), 64)
        for entry in AuditEntry.objects.all():
            self.assertNotIn(code, str(entry.new_value))
            self.assertNotIn(code, entry.reason)

    def test_asking_again_replaces_the_code_and_resets_wrong_tries(self):
        self.ask()
        Device.objects.filter(pk=self.pending.pk).update(pairing_attempts=3)
        second = self.ask().json()["pairing_code"]
        row = Device.objects.get(pk=self.pending.pk)
        self.assertEqual(row.pairing_attempts, 0)
        self.assertTrue(check_pairing_code(
            business_id=self.shop.id, device_id=self.pending.id, code=second))

    # ---- 400 ----

    def test_a_device_id_that_is_not_a_uuid_gives_400(self):
        response = self.call("post", url_for("my-phone"), self.raw)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"detail": "The device id must be a UUID."})

    # ---- 401 ----

    def test_no_token_gives_401(self):
        self.assertEqual(self.call("post", url_for(self.pending.id)).status_code, 401)

    def test_a_wrong_token_gives_401(self):
        response = self.call("post", url_for(self.pending.id), "not-a-real-token")
        self.assertEqual(response.status_code, 401)

    # ---- 403: one answer for every reason ----

    def assert_cannot_pair(self, response):
        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json(), {"detail": "This device cannot be paired by you."}
        )

    def test_a_request_from_a_different_phone_gets_403(self):
        # The owner asks from the authorized phone for the pending phone's code.
        authorized_raw = self.log_in()
        self.assert_cannot_pair(self.ask(raw=authorized_raw))
        row = Device.objects.get(pk=self.pending.pk)
        self.assertEqual(row.pairing_code_hash, "")

    def test_a_phone_that_is_not_registered_yet_gets_403(self):
        new_id = new_uuid7()
        raw = self.log_in(device_id=new_id)
        self.assert_cannot_pair(self.ask(device_id=new_id, raw=raw))

    def test_a_device_registered_by_someone_else_gets_403(self):
        theirs = self.make_device("pending", registered_by=self.manager)
        raw = self.log_in(device_id=theirs.id)  # the owner logs in on it
        self.assert_cannot_pair(self.ask(device_id=theirs.id, raw=raw))

    def test_an_authorized_device_gets_403(self):
        raw = self.log_in()
        self.assert_cannot_pair(self.ask(device_id=self.device.id, raw=raw))

    def test_a_device_of_another_shop_gets_the_same_403(self):
        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        foreign = self.make_device("pending", other_shop, other_owner)
        response = self.ask(device_id=foreign.id)
        self.assert_cannot_pair(response)
        self.assertNotIn("Other Shop", response.content.decode())

    # ---- other methods ----

    def test_get_is_not_allowed(self):
        response = self.call("get", url_for(self.pending.id), self.raw)
        self.assertEqual(response.status_code, 405)