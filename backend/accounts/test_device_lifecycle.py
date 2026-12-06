"""Deactivating and reactivating a device, rule by rule."""
from unittest import mock

from django.contrib.auth.models import AnonymousUser
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from accounts.device_approval import (
    ApprovalLocked,
    ApprovalNotAllowed,
    InvalidApprovalTarget,
    InvalidReason,
    WrongPassword,
)
from accounts.device_lifecycle import (
    MAX_REASON_LENGTH,
    LastAuthorizedDevice,
    deactivate_device,
    reactivate_device,
)
from accounts.models import Business, Device, User
from accounts.password_check import LOCK_DURATION, MAX_PASSWORD_ATTEMPTS
from audit.models import AuditEntry
from core.ids import new_uuid7

PASSWORD = "a-long-test-password"
WRONG = "a-wrong-test-password"
VERIFY = "accounts.device_lifecycle.verify_current_password"
RECORD = "accounts.device_lifecycle.record"
DEFAULT = object()


def make_user(phone, password=None, **fields):
    user = User(phone_number=phone, full_name="Test Person", **fields)
    if password:
        user.set_password(password)
    user.save()
    return user


class DeviceLifecycleConstantsTests(SimpleTestCase):
    """No database is used."""

    def test_the_last_device_refusal_has_its_own_label(self):
        self.assertEqual(LastAuthorizedDevice.label, "last_authorized_device")
        self.assertEqual(MAX_REASON_LENGTH, 500)


class DeviceLifecycleBase(TestCase):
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
        self.approver = self.make_authorized(
            name="Cashier computer", platform="windows", registered_by=self.owner,
            authorized_via="first_device", authorized_by=None,
        )
        self.phone = self.make_authorized(name="Counter phone")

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
            "status": "deactivated", "authorized_at": self.now,
            "authorized_via": "owner_approval", "authorized_by": self.owner,
            "deactivated_at": self.now, "deactivated_by": self.owner,
        }
        data.update(fields)
        return self.make_device(**data)

    def make_rejected(self, **fields):
        data = {
            "status": "deactivated", "deactivated_at": self.now,
            "deactivated_by": self.owner,
        }
        data.update(fields)
        return self.make_device(**data)

    def other_shop_authorized(self, **fields):
        return self.make_authorized(
            business=self.other_shop, registered_by=self.other_owner,
            authorized_by=self.other_owner, **fields,
        )

    def deactivate_directly(self, device):
        Device.objects.filter(pk=device.pk).update(
            status="deactivated", deactivated_at=self.now, deactivated_by=self.owner
        )

    def assert_password_untouched(self):
        self.assertEqual(self.fresh(self.owner).password_check_failures, 0)

    def call_deactivate(self, actor, approving=DEFAULT, device_id=DEFAULT,
                        password=PASSWORD, reason="Phone was lost"):
        if approving is DEFAULT:
            approving = self.saved(self.approver)
        if device_id is DEFAULT:
            device_id = self.phone.id
        return deactivate_device(
            actor=actor, approving_device=approving, device_id=device_id,
            password=password, reason=reason, now=self.now,
        )

    def deactivate(self, **kwargs):
        return self.call_deactivate(self.fresh(self.owner), **kwargs)


class DeactivateDeviceTests(DeviceLifecycleBase):
    def test_the_owner_deactivates_an_authorized_device_with_the_password_and_a_reason(self):
        before = self.saved(self.phone)
        result = self.deactivate(reason="  Phone was lost  ")
        self.assertEqual(result.pk, self.phone.pk)
        saved = self.saved(self.phone)
        self.assertEqual(saved.status, "deactivated")
        self.assertEqual(saved.deactivated_by, self.owner)
        self.assertEqual(saved.deactivated_at, self.now)
        self.assertEqual(saved.authorized_at, before.authorized_at)
        self.assertEqual(saved.authorized_by, before.authorized_by)
        self.assertEqual(saved.authorized_via, "owner_approval")
        self.assertEqual(self.saved(self.approver).status, "authorized")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.deactivated")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_type, "device")
        self.assertEqual(entry.target_id, self.phone.id)
        self.assertEqual(entry.reason, "Phone was lost")
        self.assertEqual(entry.previous_value, {"status": "authorized"})
        self.assertEqual(entry.new_value, {"status": "deactivated"})

    def test_the_reason_is_optional(self):
        for reason in (None, "", "   "):
            with self.subTest(reason=reason):
                device = self.make_authorized(name="Spare phone")
                self.deactivate(device_id=device.id, reason=reason)
                self.assertEqual(self.saved(device).status, "deactivated")
        entries = AuditEntry.objects.filter(action="device.deactivated")
        self.assertEqual(entries.count(), 3)
        for entry in entries:
            self.assertEqual(entry.reason, "")
            self.assertEqual(entry.outcome, "success")

    def test_a_reason_that_is_given_must_be_text_of_at_most_500_characters(self):
        for bad in (123, ["x"], "x" * (MAX_REASON_LENGTH + 1)):
            with self.subTest(reason=bad):
                with self.assertRaises(InvalidReason):
                    self.deactivate(reason=bad)
        self.assertEqual(self.saved(self.phone).status, "authorized")
        self.assert_password_untouched()
        self.assertEqual(AuditEntry.objects.count(), 0)
        self.deactivate(reason="x" * MAX_REASON_LENGTH)
        self.assertEqual(self.saved(self.phone).status, "deactivated")

    def test_a_wrong_password_is_counted_and_the_device_stays_authorized(self):
        with self.assertRaises(WrongPassword):
            self.deactivate(password=WRONG)
        self.assertEqual(self.saved(self.phone).status, "authorized")
        self.assertEqual(self.fresh(self.owner).password_check_failures, 1)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.deactivated")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_id, self.phone.id)
        self.assertEqual(entry.new_value, {"refusal": "wrong_password"})

    def test_five_wrong_passwords_lock_deactivation_without_any_hashing(self):
        for _ in range(MAX_PASSWORD_ATTEMPTS):
            with self.assertRaises(WrongPassword):
                self.deactivate(password=WRONG)
        owner = self.fresh(self.owner)
        self.assertEqual(owner.password_check_locked_until, self.now + LOCK_DURATION)
        with mock.patch.object(User, "check_password") as check:
            with self.assertRaises(ApprovalLocked):
                self.deactivate()
            check.assert_not_called()
        self.assertEqual(self.saved(self.phone).status, "authorized")
        self.assertEqual(AuditEntry.objects.filter(outcome="denied").count(), 6)
        self.assertEqual(
            AuditEntry.objects.order_by("id").last().new_value, {"refusal": "locked"}
        )

    def test_a_right_password_after_wrong_ones_resets_the_counter(self):
        for _ in range(2):
            with self.assertRaises(WrongPassword):
                self.deactivate(password=WRONG)
        self.assertEqual(self.fresh(self.owner).password_check_failures, 2)
        self.deactivate()
        self.assertEqual(self.fresh(self.owner).password_check_failures, 0)

    def test_people_who_may_not_deactivate_are_refused_and_nothing_is_counted(self):
        actors = (
            ("manager", self.fresh(self.juma)),
            ("platform admin", self.fresh(self.admin)),
            ("nobody", None),
            ("anonymous", AnonymousUser()),
        )
        for label, actor in actors:
            with self.subTest(actor=label):
                with mock.patch(VERIFY) as verify:
                    with self.assertRaises(ApprovalNotAllowed):
                        self.call_deactivate(actor)
                    verify.assert_not_called()
        self.assert_password_untouched()
        self.assertEqual(self.saved(self.phone).status, "authorized")

    def test_a_deactivated_owner_is_refused(self):
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        with self.assertRaises(ApprovalNotAllowed):
            self.deactivate()
        self.assertEqual(self.saved(self.phone).status, "authorized")

    def test_an_owner_of_a_suspended_shop_is_refused(self):
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        with self.assertRaises(ApprovalNotAllowed):
            self.deactivate()
        self.assertEqual(self.saved(self.phone).status, "authorized")

    def test_an_approving_device_that_is_not_authorized_here_is_refused(self):
        pending = self.make_device(name="Pending phone")
        deactivated = self.make_deactivated(name="Old phone")
        other_device = self.other_shop_authorized()
        for label, approving in (
            ("pending", pending),
            ("deactivated", deactivated),
            ("another shop", other_device),
            ("none", None),
            ("not a device", "not a device"),
        ):
            with self.subTest(approving=label):
                with self.assertRaises(ApprovalNotAllowed):
                    self.deactivate(approving=approving)
        self.assert_password_untouched()
        self.assertEqual(self.saved(self.phone).status, "authorized")

    def test_targets_that_cannot_be_deactivated_are_refused_without_counting(self):
        pending = self.make_device(name="Pending phone")
        deactivated = self.make_deactivated(name="Old phone")
        rejected = self.make_rejected(name="Rejected phone")
        other_device = self.other_shop_authorized()
        targets = (
            ("pending", pending.id),
            ("already deactivated", deactivated.id),
            ("rejected", rejected.id),
            ("another shop", other_device.id),
            ("unknown", new_uuid7()),
            ("not an id", "not-a-uuid"),
            ("none", None),
        )
        with mock.patch(VERIFY) as verify:
            for label, target_id in targets:
                with self.subTest(target=label):
                    with self.assertRaises(InvalidApprovalTarget):
                        self.deactivate(device_id=target_id)
            verify.assert_not_called()
        self.assertEqual(self.saved(other_device).status, "authorized")
        self.assertEqual(self.saved(self.phone).status, "authorized")
        self.assert_password_untouched()

    def test_a_refusal_with_nobody_logged_in_is_recorded_as_unknown(self):
        for actor in (None, AnonymousUser()):
            with self.assertRaises(ApprovalNotAllowed):
                self.call_deactivate(actor)
        entries = AuditEntry.objects.all()
        self.assertEqual(entries.count(), 2)
        for entry in entries:
            self.assertIsNone(entry.actor)
            self.assertEqual(entry.actor_name, "Unknown")
            self.assertIsNone(entry.business)
            self.assertEqual(entry.outcome, "denied")

    def test_a_refusal_for_a_manager_is_recorded_with_the_manager_as_actor(self):
        with self.assertRaises(ApprovalNotAllowed):
            self.call_deactivate(self.fresh(self.juma))
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.deactivated")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.actor, self.juma)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_id, self.phone.id)
        self.assertEqual(entry.new_value, {"refusal": "not_allowed"})

    def test_an_approving_device_of_another_shop_is_recorded_without_the_device(self):
        with self.assertRaises(ApprovalNotAllowed):
            self.deactivate(approving=self.other_shop_authorized())
        entry = AuditEntry.objects.get()
        self.assertIsNone(entry.device)
        self.assertEqual(entry.business, self.shop)
        self.assertEqual(entry.actor, self.owner)

    def test_a_device_can_deactivate_itself_while_another_authorized_device_remains(self):
        result = self.deactivate(device_id=self.approver.id, reason="Replacing it")
        self.assertEqual(result.pk, self.approver.pk)
        saved = self.saved(self.approver)
        self.assertEqual(saved.status, "deactivated")
        self.assertEqual(saved.authorized_via, "first_device")
        self.assertEqual(self.saved(self.phone).status, "authorized")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_id, self.approver.id)

    def test_the_last_authorized_device_cannot_deactivate_itself(self):
        self.deactivate_directly(self.phone)
        with mock.patch(VERIFY) as verify:
            with self.assertRaises(LastAuthorizedDevice):
                self.deactivate(device_id=self.approver.id)
            verify.assert_not_called()
        self.assertEqual(self.saved(self.approver).status, "authorized")
        self.assert_password_untouched()
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.deactivated")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.new_value, {"refusal": "last_authorized_device"})

    def test_the_last_device_rule_is_checked_again_inside_the_transaction(self):
        def deactivate_the_other_device(**kwargs):
            self.deactivate_directly(self.phone)
            return True

        with mock.patch(VERIFY, side_effect=deactivate_the_other_device):
            with self.assertRaises(LastAuthorizedDevice):
                self.deactivate(device_id=self.approver.id)
        self.assertEqual(self.saved(self.approver).status, "authorized")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"refusal": "last_authorized_device"})

    def test_a_device_deactivated_between_the_checks_and_the_change_is_not_deactivated_again(self):
        def deactivate_in_the_gap(**kwargs):
            self.deactivate_directly(self.phone)
            return True

        with mock.patch(VERIFY, side_effect=deactivate_in_the_gap):
            with self.assertRaises(InvalidApprovalTarget):
                self.deactivate()
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"refusal": "invalid_target"})

    def test_an_approving_device_deactivated_in_the_gap_cannot_deactivate(self):
        def deactivate_the_approver(**kwargs):
            self.deactivate_directly(self.approver)
            return True

        with mock.patch(VERIFY, side_effect=deactivate_the_approver):
            with self.assertRaises(ApprovalNotAllowed):
                self.deactivate()
        self.assertEqual(self.saved(self.phone).status, "authorized")

    def test_an_owner_deactivated_in_the_gap_cannot_deactivate(self):
        def deactivate_the_owner(**kwargs):
            User.objects.filter(pk=self.owner.pk).update(is_active=False)
            return True

        with mock.patch(VERIFY, side_effect=deactivate_the_owner):
            with self.assertRaises(ApprovalNotAllowed):
                self.deactivate()
        self.assertEqual(self.saved(self.phone).status, "authorized")

    def test_a_failed_audit_write_undoes_the_deactivation(self):
        with mock.patch(RECORD, side_effect=RuntimeError("audit failed")):
            with self.assertRaises(RuntimeError):
                self.deactivate()
        saved = self.saved(self.phone)
        self.assertEqual(saved.status, "authorized")
        self.assertIsNone(saved.deactivated_at)
        self.assertIsNone(saved.deactivated_by)
        self.assertEqual(AuditEntry.objects.count(), 0)

    def test_deactivating_one_device_leaves_the_others_alone(self):
        third = self.make_authorized(name="Third phone")
        self.deactivate()
        self.assertEqual(self.saved(third).status, "authorized")
        self.assertEqual(self.saved(self.approver).status, "authorized")


class ReactivateDeviceTests(DeviceLifecycleBase):
    def setUp(self):
        super().setUp()
        self.old = self.make_deactivated(name="Old phone")

    def call_reactivate(self, actor, approving=DEFAULT, device_id=DEFAULT,
                        password=PASSWORD, reason="Found the phone"):
        if approving is DEFAULT:
            approving = self.saved(self.approver)
        if device_id is DEFAULT:
            device_id = self.old.id
        return reactivate_device(
            actor=actor, approving_device=approving, device_id=device_id,
            password=password, reason=reason, now=self.now,
        )

    def reactivate(self, **kwargs):
        return self.call_reactivate(self.fresh(self.owner), **kwargs)

    def test_the_owner_reactivates_a_deactivated_device_with_the_password_and_a_reason(self):
        before = self.saved(self.old)
        result = self.reactivate(reason="  Found the phone  ")
        self.assertEqual(result.pk, self.old.pk)
        saved = self.saved(self.old)
        self.assertEqual(saved.status, "authorized")
        self.assertIsNone(saved.deactivated_at)
        self.assertIsNone(saved.deactivated_by)
        self.assertEqual(saved.authorized_at, before.authorized_at)
        self.assertEqual(saved.authorized_by, before.authorized_by)
        self.assertEqual(saved.authorized_via, "owner_approval")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.reactivated")
        self.assertEqual(entry.outcome, "success")
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.device, self.approver)
        self.assertEqual(entry.target_id, self.old.id)
        self.assertEqual(entry.reason, "Found the phone")
        self.assertEqual(entry.previous_value, {"status": "deactivated"})
        self.assertEqual(entry.new_value, {"status": "authorized"})

    def test_reactivation_keeps_the_original_authorization_and_the_first_device_slot(self):
        second = self.make_authorized(name="Second computer")
        self.deactivate_directly(self.approver)
        before = self.saved(self.approver)
        self.reactivate(approving=self.saved(second), device_id=self.approver.id)
        saved = self.saved(self.approver)
        self.assertEqual(saved.status, "authorized")
        self.assertEqual(saved.authorized_via, "first_device")
        self.assertEqual(saved.authorized_at, before.authorized_at)
        self.assertIsNone(saved.authorized_by)
        first_devices = Device.objects.filter(
            business=self.shop, authorized_via="first_device"
        )
        self.assertEqual(first_devices.count(), 1)

    def test_a_written_reason_of_one_to_five_hundred_characters_is_required(self):
        bad_reasons = (None, "", "   ", 123, "x" * (MAX_REASON_LENGTH + 1))
        for bad in bad_reasons:
            with self.subTest(reason=bad):
                with self.assertRaises(InvalidReason):
                    self.reactivate(reason=bad)
        self.assertEqual(self.saved(self.old).status, "deactivated")
        self.assert_password_untouched()
        self.assertEqual(AuditEntry.objects.count(), 0)
        self.reactivate(reason="x" * MAX_REASON_LENGTH)
        self.assertEqual(self.saved(self.old).status, "authorized")

    def test_a_wrong_password_is_counted_and_the_device_stays_deactivated(self):
        with self.assertRaises(WrongPassword):
            self.reactivate(password=WRONG)
        self.assertEqual(self.saved(self.old).status, "deactivated")
        self.assertEqual(self.fresh(self.owner).password_check_failures, 1)
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.action, "device.reactivated")
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"refusal": "wrong_password"})

    def test_five_wrong_passwords_lock_reactivation_without_any_hashing(self):
        for _ in range(MAX_PASSWORD_ATTEMPTS):
            with self.assertRaises(WrongPassword):
                self.reactivate(password=WRONG)
        with mock.patch.object(User, "check_password") as check:
            with self.assertRaises(ApprovalLocked):
                self.reactivate()
            check.assert_not_called()
        self.assertEqual(self.saved(self.old).status, "deactivated")
        self.assertEqual(
            AuditEntry.objects.order_by("id").last().new_value, {"refusal": "locked"}
        )

    def test_people_who_may_not_reactivate_are_refused_and_nothing_is_counted(self):
        actors = (
            ("manager", self.fresh(self.juma)),
            ("platform admin", self.fresh(self.admin)),
            ("nobody", None),
            ("anonymous", AnonymousUser()),
        )
        for label, actor in actors:
            with self.subTest(actor=label):
                with mock.patch(VERIFY) as verify:
                    with self.assertRaises(ApprovalNotAllowed):
                        self.call_reactivate(actor)
                    verify.assert_not_called()
        self.assert_password_untouched()
        self.assertEqual(self.saved(self.old).status, "deactivated")

    def test_an_approving_device_that_is_not_authorized_here_is_refused(self):
        pending = self.make_device(name="Pending phone")
        other_device = self.other_shop_authorized()
        for label, approving in (
            ("pending", pending),
            ("deactivated", self.old),
            ("another shop", other_device),
        ):
            with self.subTest(approving=label):
                with self.assertRaises(ApprovalNotAllowed):
                    self.reactivate(approving=approving)
        self.assert_password_untouched()
        self.assertEqual(self.saved(self.old).status, "deactivated")

    def test_targets_that_cannot_be_reactivated_are_refused_without_counting(self):
        pending = self.make_device(name="Pending phone")
        other_deactivated = self.make_deactivated(
            business=self.other_shop, registered_by=self.other_owner,
            authorized_by=self.other_owner, deactivated_by=self.other_owner,
        )
        targets = (
            ("already authorized", self.phone.id),
            ("pending", pending.id),
            ("another shop", other_deactivated.id),
            ("unknown", new_uuid7()),
            ("not an id", "not-a-uuid"),
            ("none", None),
        )
        with mock.patch(VERIFY) as verify:
            for label, target_id in targets:
                with self.subTest(target=label):
                    with self.assertRaises(InvalidApprovalTarget):
                        self.reactivate(device_id=target_id)
            verify.assert_not_called()
        self.assertEqual(self.saved(other_deactivated).status, "deactivated")
        self.assert_password_untouched()

    def test_a_rejected_device_is_never_reactivated(self):
        rejected = self.make_rejected(name="Rejected phone")
        with mock.patch(VERIFY) as verify:
            with self.assertRaises(InvalidApprovalTarget):
                self.reactivate(device_id=rejected.id)
            verify.assert_not_called()
        saved = self.saved(rejected)
        self.assertEqual(saved.status, "deactivated")
        self.assertIsNone(saved.authorized_at)
        self.assertEqual(saved.authorized_via, "")
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"refusal": "invalid_target"})

    def test_a_device_reactivated_between_the_checks_and_the_change_is_not_reactivated_again(self):
        def reactivate_in_the_gap(**kwargs):
            Device.objects.filter(pk=self.old.pk).update(
                status="authorized", deactivated_at=None, deactivated_by=None
            )
            return True

        with mock.patch(VERIFY, side_effect=reactivate_in_the_gap):
            with self.assertRaises(InvalidApprovalTarget):
                self.reactivate()
        entry = AuditEntry.objects.get()
        self.assertEqual(entry.outcome, "denied")
        self.assertEqual(entry.new_value, {"refusal": "invalid_target"})

    def test_an_approving_device_deactivated_in_the_gap_cannot_reactivate(self):
        second = self.make_authorized(name="Second computer")

        def deactivate_the_approver(**kwargs):
            self.deactivate_directly(second)
            return True

        with mock.patch(VERIFY, side_effect=deactivate_the_approver):
            with self.assertRaises(ApprovalNotAllowed):
                self.reactivate(approving=self.saved(second))
        self.assertEqual(self.saved(self.old).status, "deactivated")

    def test_a_failed_audit_write_undoes_the_reactivation(self):
        with mock.patch(RECORD, side_effect=RuntimeError("audit failed")):
            with self.assertRaises(RuntimeError):
                self.reactivate()
        saved = self.saved(self.old)
        self.assertEqual(saved.status, "deactivated")
        self.assertEqual(saved.deactivated_at, self.now)
        self.assertEqual(saved.deactivated_by, self.owner)
        self.assertEqual(AuditEntry.objects.count(), 0)