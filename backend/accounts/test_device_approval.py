"""Approving and rejecting a pending device, rule by rule."""
from unittest import mock

from django.contrib.auth.models import AnonymousUser
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.device_approval import (
    MAX_REJECTION_REASON_LENGTH,
    ApprovalLocked,
    ApprovalNotAllowed,
    InvalidApprovalTarget,
    InvalidReason,
    WrongPairingCode,
    WrongPassword,
    approve_device,
    reject_device,
)
from accounts.models import Business, Device, User
from accounts.pairing import PairingNotAllowed, issue_pairing_code
from accounts.password_check import LOCK_DURATION, MAX_PASSWORD_ATTEMPTS
from audit.models import AuditEntry
from core.ids import new_uuid7

PASSWORD = "a-long-test-password"
WRONG = "a-wrong-test-password"
CODE = "123456"
RANDOM = "accounts.pairing.secrets.randbelow"
CHECK_CODE = "accounts.device_approval.check_pairing_code"
VERIFY = "accounts.device_approval.verify_current_password"
RECORD = "accounts.device_approval.record"
DEFAULT = object()


def make_user(phone, password=None, **fields):
    user = User(phone_number=phone, full_name="Test Person", **fields)
    if password:
        user.set_password(password)
    user.save()
    return user


class DeviceApprovalConstantsTests(SimpleTestCase):
    """No database is used."""

    def test_each_refusal_has_its_own_short_label(self):
        self.assertEqual(
            {
                ApprovalNotAllowed.label, InvalidApprovalTarget.label,
                WrongPairingCode.label, WrongPassword.label, ApprovalLocked.label,
            },
            {"not_allowed", "invalid_target", "wrong_pairing_code",
             "wrong_password", "locked"},
        )
        self.assertEqual(MAX_REJECTION_REASON_LENGTH, 500)


class DeviceApprovalBase(TestCase):
    """These use the temporary test database. Users are made once per class,
    because hashing a password with Argon2 is deliberately slow."""

    @classmethod
    def setUpTestData(cls):
        cls.shop = Business.objects.create(name="Shop")
        cls.owner = make_user("+255700000001", PASSWORD, business=cls.shop, role="owner")
        cls.juma = make_user("+255700000002", business=cls.shop, role="manager")
        cls.other_shop = Business.objects.create(name="Other Shop")
        cls.other_owner = make_user(
            "+255700000003", business=cls.other_shop, role="owner"
        )
        cls.admin = make_user("+255700000009", is_staff=True, is_superuser=True)

    def setUp(self):
        self.now = timezone.now()
        self.approver = self.make_device(
            name="Cashier computer", platform="windows", registered_by=self.owner,
            status="authorized", authorized_at=self.now, authorized_via="first_device",
        )
        self.new_device = self.make_device(registered_by=self.juma)
        self.issue_code(self.new_device, self.juma)

    def fresh(self, user):
        return User.objects.get(pk=user.pk)

    def saved(self, device):
        return Device.objects.get(pk=device.pk)

    def make_device(self, business=None, registered_by=None, **fields):
        data = {
            "business": business or self.shop,
            "name": "New phone",
            "platform": "android",
            "registered_by": registered_by or self.juma,
        }
        data.update(fields)
        return Device.objects.create(**data)

    def make_authorized(self, **fields):
        data = {
            "status": "authorized", "authorized_at": self.now,
            "authorized_via": "owner_approval", "authorized_by": self.owner,
        }
        data.update(fields)
        return self.make_device(**data)

    def make_deactivated(self, **fields):
        data = {
            "status": "deactivated", "deactivated_at": self.now,
            "deactivated_by": self.owner,
        }
        data.update(fields)
        return self.make_device(**data)

    def issue_code(self, device, actor, code=CODE):
        with mock.patch(RANDOM, return_value=int(code)):
            return issue_pairing_code(
                actor=self.fresh(actor), device_id=device.id, now=self.now
            )

    def call(self, actor, approving=DEFAULT, device_id=DEFAULT, code=CODE,
             password=PASSWORD):
        if approving is DEFAULT:
            approving = self.saved(self.approver)
        if device_id is DEFAULT:
            device_id = self.new_device.id
        return approve_device(
            actor=actor, approving_device=approving, device_id=device_id,
            pairing_code=code, password=password, now=self.now,
        )

    def approve(self, **kwargs):
        return self.call(self.fresh(self.owner), **kwargs)

    def call_reject(self, actor, approving=DEFAULT, device_id=DEFAULT,
                    reason="Not our phone"):
        if approving is DEFAULT:
            approving = self.saved(self.approver)
        if device_id is DEFAULT:
            device_id = self.new_device.id
        return reject_device(
            actor=actor, approving_device=approving, device_id=device_id,
            reason=reason, now=self.now,
        )

    def reject(self, **kwargs):
        return self.call_reject(self.fresh(self.owner), **kwargs)

    def assert_nothing_counted(self):
        self.assertEqual(self.saved(self.new_device).pairing_attempts, 0)
        self.assertEqual(self.fresh(self.owner).password_check_failures, 0)


class ApproveDeviceTests(DeviceApprovalBase):
    def test_the_owner_approves_with_the_right_code_and_password(self):
        result = self.approve()
        self.assertEqual(result.pk, self.new_device.pk)
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "authorized")
        self.assertEqual(saved.authorized_via, "owner_approval")
        self.assertEqual(saved.authorized_by, self.owner)
        self.assertEqual(saved.authorized_at, self.now)
        self.assertIsNone(saved.deactivated_at)
        self.assertEqual(saved.pairing_code_hash, "")
        self.assertIsNone(saved.pairing_code_expires_at)
        self.assertEqual(saved.pairing_attempts, 0)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.authorized")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_type, "device")
        self.assertEqual(entry.target_id, self.new_device.id)
        self.assertEqual(entry.previous_value, {"status": "pending"})
        self.assertEqual(
            entry.new_value, {"status": "authorized", "method": "owner_approval"}
        )

    def test_the_same_approval_cannot_be_repeated(self):
        self.approve()
        with self.assertRaises(InvalidApprovalTarget):
            self.approve()
        self.assertEqual(AuditEntry.objects.filter(outcome="success").count(), 1)
        self.assertEqual(AuditEntry.objects.filter(outcome="denied").count(), 1)

    def test_a_wrong_code_is_counted_and_the_password_is_never_checked(self):
        with mock.patch(VERIFY) as verify:
            with self.assertRaises(WrongPairingCode):
                self.approve(code="000000")
            verify.assert_not_called()
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "pending")
        self.assertEqual(saved.pairing_attempts, 1)
        self.assertEqual(self.fresh(self.owner).password_check_failures, 0)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.authorized")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_id, self.new_device.id)
        self.assertEqual(entry.new_value, {"refusal": "wrong_pairing_code"})

    def test_a_right_code_with_a_wrong_password_counts_a_password_failure(self):
        with self.assertRaises(WrongPassword):
            self.approve(password=WRONG)
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "pending")
        self.assertNotEqual(saved.pairing_code_hash, "")
        self.assertEqual(saved.pairing_attempts, 0)
        self.assertEqual(self.fresh(self.owner).password_check_failures, 1)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"refusal": "wrong_password"})

    def test_wrong_codes_survive_the_refusal_and_five_of_them_void_the_code(self):
        for expected in (1, 2, 3):
            with self.assertRaises(WrongPairingCode):
                self.approve(code="000000")
            self.assertEqual(self.saved(self.new_device).pairing_attempts, expected)
        for _ in range(2):
            with self.assertRaises(WrongPairingCode):
                self.approve(code="000000")
        saved = self.saved(self.new_device)
        self.assertEqual(saved.pairing_code_hash, "")
        self.assertEqual(saved.pairing_attempts, 0)
        with self.assertRaises(WrongPairingCode):
            self.approve()
        self.assertEqual(self.saved(self.new_device).status, "pending")

    def test_five_wrong_passwords_lock_approval_without_any_hashing(self):
        for _ in range(MAX_PASSWORD_ATTEMPTS):
            with self.assertRaises(WrongPassword):
                self.approve(password=WRONG)
        owner = self.fresh(self.owner)
        self.assertEqual(owner.password_check_locked_until, self.now + LOCK_DURATION)
        with mock.patch.object(User, "check_password") as check:
            with self.assertRaises(ApprovalLocked) as caught:
                self.approve()
            check.assert_not_called()
        self.assertEqual(caught.exception.locked_until, self.now + LOCK_DURATION)
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "pending")
        self.assertNotEqual(saved.pairing_code_hash, "")
        self.assertEqual(AuditEntry.objects.filter(outcome="denied").count(), 6)
        self.assertEqual(
            AuditEntry.objects.order_by("id").last().new_value, {"refusal": "locked"}
        )

    def test_a_right_password_after_wrong_ones_resets_the_counter(self):
        for _ in range(2):
            with self.assertRaises(WrongPassword):
                self.approve(password=WRONG)
        self.assertEqual(self.fresh(self.owner).password_check_failures, 2)
        self.approve()
        self.assertEqual(self.fresh(self.owner).password_check_failures, 0)

    def test_people_who_may_not_approve_are_refused_and_nothing_is_counted(self):
        actors = (
            ("manager", self.fresh(self.juma)),
            ("platform admin", self.fresh(self.admin)),
            ("nobody", None),
            ("anonymous", AnonymousUser()),
        )
        for label, actor in actors:
            with self.subTest(actor=label):
                with mock.patch(CHECK_CODE) as check, mock.patch(VERIFY) as verify:
                    with self.assertRaises(ApprovalNotAllowed):
                        self.call(actor)
                    check.assert_not_called()
                    verify.assert_not_called()
        self.assert_nothing_counted()
        self.assertEqual(self.saved(self.new_device).status, "pending")

    def test_a_deactivated_owner_is_refused(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        with self.assertRaises(ApprovalNotAllowed):
            self.approve()
        self.assertEqual(self.saved(self.new_device).status, "pending")
        self.assertEqual(self.saved(self.new_device).pairing_attempts, 0)

    def test_an_owner_of_a_suspended_shop_is_refused(self):
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        with self.assertRaises(ApprovalNotAllowed):
            self.approve()
        self.assertEqual(self.saved(self.new_device).status, "pending")
        self.assertEqual(self.saved(self.new_device).pairing_attempts, 0)

    def test_an_approving_device_that_is_not_authorized_here_is_refused(self):
        pending = self.make_device(name="Another pending phone")
        deactivated = self.make_deactivated(name="Old phone")
        other_shop_device = self.make_authorized(
            business=self.other_shop, registered_by=self.other_owner,
            authorized_by=self.other_owner,
        )
        for label, approving in (
            ("pending", pending),
            ("deactivated", deactivated),
            ("another shop", other_shop_device),
            ("none", None),
            ("not a device", "not a device"),
        ):
            with self.subTest(approving=label):
                with self.assertRaises(ApprovalNotAllowed):
                    self.approve(approving=approving)
        self.assert_nothing_counted()
        self.assertEqual(self.saved(self.new_device).status, "pending")

    def test_targets_that_cannot_be_approved_are_refused_without_counting(self):
        other_pending = self.make_device(
            business=self.other_shop, registered_by=self.other_owner,
            name="Other pending phone",
        )
        self.issue_code(other_pending, self.other_owner)
        targets = (
            ("another shop", other_pending.id),
            ("already authorized", self.approver.id),
            ("deactivated", self.make_deactivated(name="Old phone").id),
            ("unknown", new_uuid7()),
            ("not an id", "not-a-uuid"),
            ("none", None),
        )
        for label, target_id in targets:
            with self.subTest(target=label):
                with self.assertRaises(InvalidApprovalTarget):
                    self.approve(device_id=target_id)
        other_saved = self.saved(other_pending)
        self.assertEqual(other_saved.pairing_attempts, 0)
        self.assertNotEqual(other_saved.pairing_code_hash, "")
        self.assertEqual(self.saved(self.approver).status, "authorized")
        self.assert_nothing_counted()

    def test_a_refusal_with_nobody_logged_in_is_recorded_as_unknown(self):
        for actor in (None, AnonymousUser()):
            with self.assertRaises(ApprovalNotAllowed):
                self.call(actor)
        entries = AuditEntry.objects.all()
        self.assertEqual(entries.count(), 2)
        for entry in entries:
            self.assertIsNone(entry.actor)
            self.assertEqual(entry.actor_name, "Unknown")
            self.assertIsNone(entry.business)
            self.assertEqual(entry.outcome, "denied")

    def test_a_refusal_for_a_manager_is_recorded_with_the_manager_as_actor(self):
        with self.assertRaises(ApprovalNotAllowed):
            self.call(self.fresh(self.juma))
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.authorized")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.actor, self.juma)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_id, self.new_device.id)
        self.assertEqual(entry.new_value, {"refusal": "not_allowed"})

    def test_an_approving_device_of_another_shop_is_recorded_without_the_device(self):
        other_shop_device = self.make_authorized(
            business=self.other_shop, registered_by=self.other_owner,
            authorized_by=self.other_owner,
        )
        with self.assertRaises(ApprovalNotAllowed):
            self.approve(approving=other_shop_device)
        entry = AuditEntry.objects.get()
        self.assertIsNone(entry.device)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.actor, self.owner)

    def test_a_failed_audit_write_undoes_the_approval(self):
        with mock.patch(RECORD, side_effect=RuntimeError("audit failed")):
            with self.assertRaises(RuntimeError):
                self.approve()
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "pending")
        self.assertIsNone(saved.authorized_at)
        self.assertEqual(saved.authorized_via, "")
        self.assertNotEqual(saved.pairing_code_hash, "")
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_a_device_rejected_between_the_checks_and_the_approval_is_not_approved(self):
        def reject_in_the_gap(**kwargs):
            Device.objects.filter(pk=self.new_device.pk).update(
                status="deactivated", deactivated_at=self.now,
                deactivated_by=self.owner, pairing_code_hash="",
                pairing_code_expires_at=None,
            )
            return True

        with mock.patch(VERIFY, side_effect=reject_in_the_gap):
            with self.assertRaises(InvalidApprovalTarget):
                self.approve()
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "deactivated")
        self.assertEqual(saved.authorized_via, "")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"refusal": "invalid_target"})

    def test_an_approving_device_deactivated_in_the_gap_cannot_approve(self):
        def deactivate_the_approver(**kwargs):
            Device.objects.filter(pk=self.approver.pk).update(
                status="deactivated", deactivated_at=self.now,
                deactivated_by=self.owner,
            )
            return True

        with mock.patch(VERIFY, side_effect=deactivate_the_approver):
            with self.assertRaises(ApprovalNotAllowed):
                self.approve()
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "pending")
        self.assertNotEqual(saved.pairing_code_hash, "")

    def test_an_owner_deactivated_in_the_gap_cannot_approve(self):
        def deactivate_the_owner(**kwargs):
            User.objects.filter(pk=self.owner.pk).update(is_active=False)
            return True

        with mock.patch(VERIFY, side_effect=deactivate_the_owner):
            with self.assertRaises(ApprovalNotAllowed):
                self.approve()
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "pending")
        self.assertNotEqual(saved.pairing_code_hash, "")

    def test_approving_one_device_leaves_other_pending_devices_alone(self):
        other = self.make_device(name="Second pending phone")
        self.issue_code(other, self.juma, code="654321")
        self.approve()
        saved = self.saved(other)
        self.assertEqual(saved.status, "pending")
        self.assertNotEqual(saved.pairing_code_hash, "")
        self.assertEqual(saved.pairing_attempts, 0)


class RejectDeviceTests(DeviceApprovalBase):
    def test_the_owner_rejects_a_pending_device_with_a_reason(self):
        result = self.reject(reason="  Not our phone  ")
        self.assertEqual(result.pk, self.new_device.pk)
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "deactivated")
        self.assertEqual(saved.deactivated_by, self.owner)
        self.assertEqual(saved.deactivated_at, self.now)
        self.assertIsNone(saved.authorized_at)
        self.assertEqual(saved.authorized_via, "")
        self.assertEqual(saved.pairing_code_hash, "")
        self.assertIsNone(saved.pairing_code_expires_at)
        self.assertEqual(saved.pairing_attempts, 0)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.rejected")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_id, self.new_device.id)
        self.assertEqual(entry.reason, "Not our phone")
        self.assertEqual(entry.previous_value, {"status": "pending"})
        self.assertEqual(entry.new_value, {"status": "deactivated"})

    def test_rejecting_needs_no_password_and_no_pairing_code(self):
        with mock.patch(CHECK_CODE) as check, mock.patch(VERIFY) as verify:
            self.reject()
            check.assert_not_called()
            verify.assert_not_called()
        self.assertEqual(self.saved(self.new_device).status, "deactivated")

    def test_a_reason_of_one_to_five_hundred_characters_is_required(self):
        for bad in (None, "", "   ", 123, "x" * (MAX_REJECTION_REASON_LENGTH + 1)):
            with self.subTest(reason=bad):
                with self.assertRaises(InvalidReason):
                    self.reject(reason=bad)
        self.assertEqual(self.saved(self.new_device).status, "pending")
        self.assertEqual(AuditEntry.objects.count(), 0)
        self.reject(reason="x" * MAX_REJECTION_REASON_LENGTH)
        self.assertEqual(self.saved(self.new_device).status, "deactivated")

    def test_a_manager_is_refused_and_the_refusal_is_recorded(self):
        for reason in ("Not our phone", ""):
            with self.subTest(reason=reason):
                with self.assertRaises(ApprovalNotAllowed):
                    self.call_reject(self.fresh(self.juma), reason=reason)
        self.assertEqual(self.saved(self.new_device).status, "pending")
        entry = AuditEntry.objects.order_by("id").first()
        self.assertEqual(entry.action, "device.rejected")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.actor, self.juma)
        self.assertEqual(entry.new_value, {"refusal": "not_allowed"})

    def test_a_rejected_device_can_never_be_approved_or_paired_afterwards(self):
        self.reject()
        with self.assertRaises(InvalidApprovalTarget):
            self.approve()
        self.assertEqual(self.saved(self.new_device).status, "deactivated")
        with self.assertRaises(PairingNotAllowed):
            self.issue_code(self.new_device, self.juma)

    def test_the_approving_device_must_be_authorized(self):
        pending = self.make_device(name="Another pending phone")
        deactivated = self.make_deactivated(name="Old phone")
        for label, approving in (("pending", pending), ("deactivated", deactivated)):
            with self.subTest(approving=label):
                with self.assertRaises(ApprovalNotAllowed):
                    self.reject(approving=approving)
        self.assertEqual(self.saved(self.new_device).status, "pending")

    def test_only_a_pending_device_of_this_shop_can_be_rejected(self):
        other_pending = self.make_device(
            business=self.other_shop, registered_by=self.other_owner,
            name="Other pending phone",
        )
        for label, target_id in (
            ("another shop", other_pending.id),
            ("already authorized", self.approver.id),
            ("unknown", new_uuid7()),
        ):
            with self.subTest(target=label):
                with self.assertRaises(InvalidApprovalTarget):
                    self.reject(device_id=target_id)
        self.assertEqual(self.saved(other_pending).status, "pending")
        self.assertEqual(self.saved(self.approver).status, "authorized")

    def test_a_failed_audit_write_undoes_the_rejection(self):
        with mock.patch(RECORD, side_effect=RuntimeError("audit failed")):
            with self.assertRaises(RuntimeError):
                self.reject()
        saved = self.saved(self.new_device)
        self.assertEqual(saved.status, "pending")
        self.assertIsNone(saved.deactivated_at)
        self.assertNotEqual(saved.pairing_code_hash, "")
        self.assertEqual(AuditEntry.objects.count(), 0)