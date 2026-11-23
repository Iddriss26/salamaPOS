"""The device pairing code, rule by rule."""
from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import AnonymousUser
from django.db import transaction
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.device_services import DeviceActorNotAllowed
from accounts.models import Business, Device, User
from accounts.pairing import (
    MAX_PAIRING_ATTEMPTS,
    PAIRING_CODE_LIFETIME,
    PairingNotAllowed,
    check_pairing_code,
    clear_pairing_code,
    issue_pairing_code,
)
from audit.models import AuditEntry
from core.ids import new_uuid7

RANDOM = "accounts.pairing.secrets.randbelow"


class PairingConstantsTests(SimpleTestCase):
    """No database is used."""

    def test_the_code_lasts_ten_minutes_and_five_wrong_tries_void_it(self):
        self.assertEqual(PAIRING_CODE_LIFETIME, timedelta(minutes=10))
        self.assertEqual(MAX_PAIRING_ATTEMPTS, 5)


class PairingBase(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create(
            phone_number="+255700000001", full_name="Owner",
            business=self.shop, role="owner",
        )
        self.juma = User.objects.create(
            phone_number="+255700000002", full_name="Juma",
            business=self.shop, role="manager",
        )
        self.other_shop = Business.objects.create(name="Other Shop")
        self.other_owner = User.objects.create(
            phone_number="+255700000003", full_name="Other Owner",
            business=self.other_shop, role="owner",
        )
        self.now = timezone.now()

    def fresh(self, user):
        """Load the user again, as the API will do for every request."""
        return User.objects.get(pk=user.pk)

    def make_device(self, registered_by=None, business=None, **fields):
        data = {
            "business": business or self.shop,
            "name": "New phone",
            "platform": "android",
            "registered_by": registered_by or self.juma,
        }
        data.update(fields)
        return Device.objects.create(**data)

    def issue(self, device, actor=None):
        return issue_pairing_code(
            actor=self.fresh(actor or self.juma), device_id=device.id, now=self.now
        )

    def pending_with_code(self, code="123456"):
        device = self.make_device()
        with mock.patch(RANDOM, return_value=int(code)):
            self.issue(device)
        return device

    def check(self, device, code, now=None, business=None):
        return check_pairing_code(
            business_id=(business or self.shop).id,
            device_id=device.id,
            code=code,
            now=now or self.now,
        )

    def saved(self, device):
        return Device.objects.get(pk=device.pk)


class IssuePairingCodeTests(PairingBase):
    def test_the_registering_user_gets_a_six_digit_code_and_only_a_fingerprint_is_stored(self):
        device = self.make_device()
        code, expires_at = self.issue(device)
        self.assertRegex(code, r"^[0-9]{6}$")
        self.assertEqual(expires_at, self.now + timedelta(minutes=10))
        saved = self.saved(device)
        self.assertRegex(saved.pairing_code_hash, r"^[0-9a-f]{64}$")
        self.assertNotEqual(saved.pairing_code_hash, code)
        self.assertEqual(saved.pairing_code_expires_at, expires_at)
        self.assertEqual(saved.pairing_attempts, 0)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_the_code_is_always_six_characters_long(self):
        device = self.make_device()
        with mock.patch(RANDOM, return_value=42):
            code, _ = self.issue(device)
        self.assertEqual(code, "000042")

    def test_the_same_code_on_two_devices_gives_two_different_fingerprints(self):
        first = self.make_device()
        second = self.make_device()
        with mock.patch(RANDOM, return_value=123456):
            code_first, _ = self.issue(first)
            code_second, _ = self.issue(second)
        self.assertEqual(code_first, code_second)
        self.assertNotEqual(
            self.saved(first).pairing_code_hash, self.saved(second).pairing_code_hash
        )

    def test_the_same_code_on_the_same_device_always_gives_the_same_fingerprint(self):
        device = self.make_device()
        with mock.patch(RANDOM, return_value=123456):
            self.issue(device)
            before = self.saved(device).pairing_code_hash
            self.issue(device)
        self.assertEqual(self.saved(device).pairing_code_hash, before)

    def test_issuing_again_replaces_the_code_and_resets_the_counter(self):
        device = self.pending_with_code("111111")
        for _ in range(3):
            self.assertFalse(self.check(device, "000000"))
        self.assertEqual(self.saved(device).pairing_attempts, 3)
        with mock.patch(RANDOM, return_value=222222):
            code, _ = self.issue(device)
        self.assertEqual(code, "222222")
        self.assertEqual(self.saved(device).pairing_attempts, 0)
        self.assertTrue(self.check(device, "222222"))
        self.assertFalse(self.check(device, "111111"))

    def test_only_the_user_who_registered_the_device_can_issue_a_code(self):
        device = self.make_device()
        with self.assertRaises(PairingNotAllowed):
            self.issue(device, actor=self.owner)
        self.assertEqual(self.saved(device).pairing_code_hash, "")

    def test_a_user_of_another_shop_cannot_issue_a_code(self):
        device = self.make_device()
        with self.assertRaises(PairingNotAllowed):
            self.issue(device, actor=self.other_owner)
        self.assertEqual(self.saved(device).pairing_code_hash, "")

    def test_a_device_that_is_not_pending_cannot_get_a_code(self):
        now = timezone.now()
        authorized = self.make_device(
            status="authorized", authorized_at=now,
            authorized_via="owner_approval", authorized_by=self.owner,
        )
        deactivated = self.make_device(
            status="deactivated", deactivated_at=now, deactivated_by=self.owner,
        )
        for device in (authorized, deactivated):
            with self.subTest(status=device.status):
                with self.assertRaises(PairingNotAllowed):
                    self.issue(device)
                self.assertEqual(self.saved(device).pairing_code_hash, "")

    def test_an_unknown_or_invalid_device_id_is_refused(self):
        for bad_id in (new_uuid7(), "not-a-uuid", None):
            with self.subTest(device_id=bad_id):
                with self.assertRaises(PairingNotAllowed):
                    issue_pairing_code(
                        actor=self.fresh(self.juma), device_id=bad_id, now=self.now
                    )

    def test_nobody_logged_in_cannot_issue_a_code(self):
        device = self.make_device()
        for actor in (None, AnonymousUser()):
            with self.subTest(actor=actor):
                with self.assertRaises(DeviceActorNotAllowed):
                    issue_pairing_code(actor=actor, device_id=device.id)

    def test_a_deactivated_user_cannot_issue_a_code(self):
        device = self.make_device()
        User.objects.filter(pk=self.juma.pk).update(is_active=False)
        with self.assertRaises(DeviceActorNotAllowed):
            self.issue(device)

    def test_a_user_of_a_suspended_shop_cannot_issue_a_code(self):
        device = self.make_device()
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        with self.assertRaises(DeviceActorNotAllowed):
            self.issue(device)


class CheckPairingCodeTests(PairingBase):
    def test_the_right_code_passes_and_is_not_consumed(self):
        device = self.pending_with_code("123456")
        self.assertTrue(self.check(device, "123456"))
        saved = self.saved(device)
        self.assertNotEqual(saved.pairing_code_hash, "")
        self.assertEqual(saved.pairing_attempts, 0)

    def test_a_wrong_code_fails_and_counts_one_attempt(self):
        device = self.pending_with_code("123456")
        self.assertFalse(self.check(device, "000000"))
        saved = self.saved(device)
        self.assertEqual(saved.pairing_attempts, 1)
        self.assertNotEqual(saved.pairing_code_hash, "")
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_five_wrong_tries_void_the_code(self):
        device = self.pending_with_code("123456")
        for _ in range(MAX_PAIRING_ATTEMPTS):
            self.assertFalse(self.check(device, "000000"))
        saved = self.saved(device)
        self.assertEqual(saved.pairing_code_hash, "")
        self.assertIsNone(saved.pairing_code_expires_at)
        self.assertEqual(saved.pairing_attempts, 0)
        self.assertFalse(self.check(device, "123456"))

    def test_the_right_code_still_works_after_four_wrong_tries(self):
        device = self.pending_with_code("123456")
        for _ in range(MAX_PAIRING_ATTEMPTS - 1):
            self.assertFalse(self.check(device, "000000"))
        self.assertEqual(self.saved(device).pairing_attempts, 4)
        self.assertTrue(self.check(device, "123456"))

    def test_the_code_expires_exactly_at_its_expiry_time(self):
        device = self.pending_with_code("123456")
        just_before = self.now + PAIRING_CODE_LIFETIME - timedelta(seconds=1)
        self.assertTrue(self.check(device, "123456", now=just_before))
        at_expiry = self.now + PAIRING_CODE_LIFETIME
        self.assertFalse(self.check(device, "123456", now=at_expiry))
        saved = self.saved(device)
        self.assertEqual(saved.pairing_code_hash, "")
        self.assertIsNone(saved.pairing_code_expires_at)
        self.assertEqual(saved.pairing_attempts, 0)

    def test_a_device_with_no_code_fails(self):
        device = self.make_device()
        self.assertFalse(self.check(device, "123456"))
        self.assertEqual(self.saved(device).pairing_attempts, 0)

    def test_malformed_codes_fail_and_count_as_attempts(self):
        bad_codes = (None, "", "12345", "1234567", "12345a", 123456, "123456\n")
        for bad in bad_codes:
            with self.subTest(code=bad):
                device = self.pending_with_code("123456")
                self.assertFalse(self.check(device, bad))
                self.assertEqual(self.saved(device).pairing_attempts, 1)

    def test_an_unknown_or_invalid_device_or_a_device_that_is_not_pending_fails(self):
        self.assertFalse(
            check_pairing_code(
                business_id=self.shop.id, device_id=new_uuid7(),
                code="123456", now=self.now,
            )
        )
        self.assertFalse(
            check_pairing_code(
                business_id=self.shop.id, device_id="not-a-uuid",
                code="123456", now=self.now,
            )
        )
        authorized = self.make_device(
            status="authorized", authorized_at=timezone.now(),
            authorized_via="owner_approval", authorized_by=self.owner,
        )
        self.assertFalse(self.check(authorized, "123456"))

    def test_another_shop_can_never_check_or_count_attempts_on_this_device(self):
        device = self.pending_with_code("123456")
        self.assertFalse(self.check(device, "123456", business=self.other_shop))
        saved = self.saved(device)
        self.assertEqual(saved.pairing_attempts, 0)
        self.assertNotEqual(saved.pairing_code_hash, "")

    def test_a_fingerprint_copied_from_another_device_does_not_work(self):
        first = self.pending_with_code("123456")
        second = self.make_device()
        first_saved = self.saved(first)
        Device.objects.filter(pk=second.pk).update(
            pairing_code_hash=first_saved.pairing_code_hash,
            pairing_code_expires_at=first_saved.pairing_code_expires_at,
        )
        self.assertFalse(self.check(second, "123456"))
        self.assertTrue(self.check(first, "123456"))

    def test_clearing_a_code_removes_it_completely(self):
        device = self.pending_with_code("123456")
        for _ in range(2):
            self.assertFalse(self.check(device, "000000"))
        clear_pairing_code(self.saved(device))
        saved = self.saved(device)
        self.assertEqual(saved.pairing_code_hash, "")
        self.assertIsNone(saved.pairing_code_expires_at)
        self.assertEqual(saved.pairing_attempts, 0)

    def test_the_counter_is_lost_if_a_caller_checks_inside_a_transaction_that_rolls_back(self):
        # This pins a known hazard so nobody forgets it: callers must check the
        # code BEFORE opening their own transaction.
        device = self.pending_with_code("123456")
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                self.assertFalse(self.check(device, "000000"))
                raise RuntimeError("the approval was refused")
        self.assertEqual(self.saved(device).pairing_attempts, 0)

    def test_the_counter_survives_when_the_caller_checks_before_its_own_transaction(self):
        device = self.pending_with_code("123456")
        self.assertFalse(self.check(device, "000000"))
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                raise RuntimeError("the approval was refused")
        self.assertEqual(self.saved(device).pairing_attempts, 1)