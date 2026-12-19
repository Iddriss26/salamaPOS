"""Creating a manager (Phase 1.3, piece 1).

create_manager: the owner, using an authorized device of the same shop, adds a
manager to the shop. It needs the owner's own password. The new manager starts
with NO permissions (the owner grants them later) and an unverified phone.

The approving device must be taken from the verified login of the caller, never
from anything the app sends in a request. That rule belongs to the API layer.

Order of checks:
1. Cheap checks, with nothing counted: the actor holds users.manage (the owner)
   and the approving device is authorized and in the same shop.
2. The details are validated: name, phone number and the manager's first
   password (Django's password rules). Bad details are not counted as wrong
   passwords.
3. The owner's password is checked BEFORE the transaction opens, so wrong
   attempts are counted even when the request is refused.
4. One transaction: lock the shop row, check the owner and device again, create
   the manager and write the audit record. If any step fails, nothing is saved.
5. A phone number that already belongs to someone is refused only AFTER the
   owner's password was right, so a stranger cannot use this to find out which
   numbers are registered.

Phone numbers and passwords are never written to the audit trail.
Callers must pass users and devices loaded fresh from the database.
"""
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from accounts.access import has_permission
from accounts.models import Business, Device, User
from accounts.password_check import (
    MAX_PASSWORD_LENGTH,
    PasswordCheckLocked,
    PasswordCheckNotAllowed,
    verify_current_password,
)
from audit.services import record
from core.phone import normalize_phone

MAX_NAME_LENGTH = 150

NOT_ALLOWED = "This request is not allowed."


class UserServiceError(Exception):
    """Base class: the request is refused. The message is safe to show."""


class UserActorNotAllowed(UserServiceError):
    """This person, shop or device may not create a manager."""


class InvalidUserDetails(UserServiceError):
    """The name or the first password is not acceptable."""


class WrongOwnerPassword(UserServiceError):
    """The owner's own password was not right."""


class OwnerPasswordLocked(UserServiceError):
    """Too many wrong passwords. The check is locked until locked_until."""

    def __init__(self, locked_until):
        super().__init__("Too many wrong passwords. Try again later.")
        self.locked_until = locked_until


class PhoneNotAvailable(UserServiceError):
    """The phone number cannot be used. The reason is never given."""


def _check_actor_and_device(actor, approving_device):
    if not isinstance(actor, User) or actor.pk is None:
        raise UserActorNotAllowed(NOT_ALLOWED)
    if not has_permission(actor, "users.manage"):
        raise UserActorNotAllowed(NOT_ALLOWED)
    if (
        not isinstance(approving_device, Device)
        or approving_device.pk is None
        or not Device.objects.filter(
            pk=approving_device.pk,
            business_id=actor.business_id,
            status=Device.Status.AUTHORIZED,
        ).exists()
    ):
        raise UserActorNotAllowed(NOT_ALLOWED)


def _clean_name(full_name):
    if not isinstance(full_name, str):
        raise InvalidUserDetails("The name must be text.")
    name = full_name.strip()
    if not name or len(name) > MAX_NAME_LENGTH:
        raise InvalidUserDetails("The name must be 1 to 150 characters.")
    return name


def _check_new_password(password, stored_phone, name):
    if not isinstance(password, str) or not password:
        raise InvalidUserDetails("The manager's password must be text.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise InvalidUserDetails("The manager's password is too long.")
    candidate = User(phone_number=stored_phone, full_name=name)
    try:
        validate_password(password, user=candidate)
    except ValidationError as error:
        raise InvalidUserDetails(" ".join(error.messages)) from None


def _check_owner_password(actor, password, now):
    try:
        password_ok = verify_current_password(actor=actor, password=password, now=now)
    except PasswordCheckLocked as error:
        raise OwnerPasswordLocked(error.locked_until) from None
    except PasswordCheckNotAllowed:
        raise UserActorNotAllowed(NOT_ALLOWED) from None
    if not password_ok:
        raise WrongOwnerPassword("The password is not right.")


def create_manager(
    *, actor, approving_device, region, phone, full_name,
    manager_password, owner_password, now=None, created_at_device=None,
):
    """Create a manager for the actor's shop. Returns the new User.

    Raises UserActorNotAllowed, InvalidUserDetails, InvalidPhoneNumber (from
    core.phone), WrongOwnerPassword, OwnerPasswordLocked or PhoneNotAvailable.
    """
    now = now or timezone.now()

    _check_actor_and_device(actor, approving_device)
    name = _clean_name(full_name)
    stored_phone = normalize_phone(region, phone)  # raises InvalidPhoneNumber
    _check_new_password(manager_password, stored_phone, name)
    _check_owner_password(actor, owner_password, now)

    try:
        with transaction.atomic():
            business = Business.objects.select_for_update().get(pk=actor.business_id)
            fresh_actor = User.objects.select_related("business").get(pk=actor.pk)
            approving = Device.objects.select_for_update().filter(
                pk=approving_device.pk, business_id=business.id
            ).first()
            if (
                not has_permission(fresh_actor, "users.manage")
                or approving is None
                or approving.status != Device.Status.AUTHORIZED
            ):
                raise UserActorNotAllowed(NOT_ALLOWED)

            manager = User.objects.create_user(
                phone, manager_password, region=region,
                full_name=name, business=business, role=User.Role.MANAGER,
            )
            record(
                action="user.created", actor=fresh_actor, business=business,
                device=approving, target_type="user", target_id=manager.id,
                new_value={"role": "manager"},
                created_at_device=created_at_device,
            )
    except IntegrityError:
        raise PhoneNotAvailable("This phone number cannot be used.") from None
    return manager