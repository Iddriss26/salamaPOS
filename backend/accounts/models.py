"""Shops (businesses) and the people who work in them.

Decision 19: many shops share one database, so every user belongs to exactly
one Business. Only the platform admin (the SalamaPOS operator) belongs to
none. Login is by phone number (see core/phone.py). Shop roles and
permissions use our own named permission flags, which come in a later step.
Django's built-in groups and permissions tables exist but are never used for
shop roles.
"""
from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.contrib.auth.models import PermissionsMixin
from django.db import models
from django.db.models import Q

from accounts.permissions import is_grantable
from core.models import BaseModel
from core.phone import ENABLED_REGIONS, InvalidPhoneNumber, normalize_phone

DEFAULT_REGION = ENABLED_REGIONS[0]


class Business(BaseModel):
    """One shop. Every shop-owned record will point back to a Business."""

    name = models.CharField(max_length=200)
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name_plural = "businesses"

    def __str__(self):
        return self.name


class UserManager(BaseUserManager):
    def get_by_natural_key(self, phone_number):
        """Find a user from a typed number such as 0788 888 888."""
        try:
            stored = normalize_phone(DEFAULT_REGION, phone_number)
        except InvalidPhoneNumber:
            raise self.model.DoesNotExist from None
        return self.get(phone_number=stored)

    def create_user(self, phone_number, password=None, region=DEFAULT_REGION, **extra_fields):
        """Create a user. The number is typed the local way and checked first."""
        stored = normalize_phone(region, phone_number)
        user = self.model(phone_number=stored, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, phone_number, password=None, **extra_fields):
        """Create a platform admin: no shop, no shop role."""
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        if extra_fields["is_staff"] is not True or extra_fields["is_superuser"] is not True:
            raise ValueError("A platform admin must have is_staff and is_superuser set.")
        return self.create_user(phone_number, password, **extra_fields)


class User(BaseModel, AbstractBaseUser, PermissionsMixin):
    """A person who logs in with a phone number."""

    class Role(models.TextChoices):
        OWNER = "owner", "Owner"
        MANAGER = "manager", "Manager"

    # Stored as E.164, for example +255788888888. Unique across the system.
    phone_number = models.CharField(max_length=16, unique=True)
    full_name = models.CharField(max_length=150)
    business = models.ForeignKey(
        Business,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="users",
    )
    role = models.CharField(max_length=10, choices=Role.choices, blank=True, default="")
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    # Empty until the SMS code is confirmed. Empty means "not verified".
    phone_verified_at = models.DateTimeField(null=True, blank=True)
    # Re-entering the password while logged in (used for sensitive actions such
    # as approving a device): wrong tries in a row, and when the check is locked
    # until. These are NOT for login itself, which gets its own protection.
    password_check_failures = models.PositiveSmallIntegerField(default=0)
    password_check_locked_until = models.DateTimeField(null=True, blank=True)
    # Login itself: wrong passwords in a row at login, and when login is locked
    # until. Separate from the two fields above, so wrong logins by a stranger
    # cannot also stop an owner from approving a device.
    login_failures = models.PositiveSmallIntegerField(default=0)
    login_locked_until = models.DateTimeField(null=True, blank=True)

    objects = UserManager()

    USERNAME_FIELD = "phone_number"
    REQUIRED_FIELDS = ["full_name"]

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["business"],
                condition=Q(role="owner"),
                name="one_owner_per_business",
            ),
            models.CheckConstraint(
                condition=(
                    Q(business__isnull=True, role="")
                    | Q(business__isnull=False, role__in=["owner", "manager"])
                ),
                name="user_role_matches_business",
            ),
        ]

    def __str__(self):
        return self.full_name
    
    
class PermissionGrant(BaseModel):
    """One row means: this user holds this permission (Decision 9, Option B).

    created_at is when the permission was granted. Revoking a permission
    deletes the row; the history of who held what comes from the audit trail.
    The master list of names lives in accounts/permissions.py.
    """

    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="permission_grants"
    )
    permission = models.CharField(max_length=64)
    granted_by = models.ForeignKey(
        User, on_delete=models.PROTECT, related_name="permission_grants_given"
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "permission"],
                name="one_grant_per_user_permission",
            ),
        ]

    def save(self, *args, **kwargs):
        # The database cannot check names against our master list, so we do.
        # is_grantable raises UnknownPermission for a name that is not listed.
        if not is_grantable(self.permission):
            raise ValueError("Owner-only permissions can never be granted.")
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.permission} for {self.user_id}"    
    
    
    
class Device(BaseModel):
    """One installation of the app, belonging to a shop (Decision 8).

    A device belongs to the shop, not to a person: any active user of the shop
    may log in on an authorized device. Logging out never changes a device's
    status. Devices are never deleted (a rule kept by our services).

    authorized_via records how a device became authorized. authorized_by is
    empty when the system authorized it automatically (first_device).
    The database allows only one first_device per shop, so only the first
    device a shop ever registers can be authorized automatically.
    """

    class Platform(models.TextChoices):
        ANDROID = "android", "Android"
        WINDOWS = "windows", "Windows"
        WEB = "web", "Web"

    class Status(models.TextChoices):
        PENDING = "pending", "Pending approval"
        AUTHORIZED = "authorized", "Authorized"
        DEACTIVATED = "deactivated", "Deactivated"

    class AuthorizedVia(models.TextChoices):
        FIRST_DEVICE = "first_device", "First device (automatic)"
        OWNER_APPROVAL = "owner_approval", "Approved by the owner"
        PLATFORM_ADMIN = "platform_admin", "Authorized by the platform admin"

    business = models.ForeignKey(
        Business, on_delete=models.PROTECT, related_name="devices"
    )
    name = models.CharField(max_length=100)
    platform = models.CharField(max_length=10, choices=Platform.choices)
    status = models.CharField(
        max_length=12, choices=Status.choices, default=Status.PENDING
    )
    registered_by = models.ForeignKey(
        User, on_delete=models.PROTECT, related_name="devices_registered"
    )
    authorized_at = models.DateTimeField(null=True, blank=True)
    authorized_by = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.PROTECT,
        related_name="devices_authorized",
    )
    authorized_via = models.CharField(
        max_length=16, choices=AuthorizedVia.choices, blank=True, default=""
    )
    deactivated_at = models.DateTimeField(null=True, blank=True)
    deactivated_by = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.PROTECT,
        related_name="devices_deactivated",
    )
    last_seen_at = models.DateTimeField(null=True, blank=True)
    # Pairing code (Step 56): a keyed fingerprint of the 6-digit code shown on a
    # pending device, when it stops working, and how many wrong tries so far.
    # The code itself is never stored.
    pairing_code_hash = models.CharField(max_length=64, blank=True, default="")
    pairing_code_expires_at = models.DateTimeField(null=True, blank=True)
    pairing_attempts = models.PositiveSmallIntegerField(default=0)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=Q(status__in=["pending", "authorized", "deactivated"]),
                name="device_status_is_valid",
            ),
            models.CheckConstraint(
                condition=~Q(status="pending") | Q(
                    authorized_at__isnull=True,
                    authorized_via="",
                    deactivated_at__isnull=True,
                ),
                name="device_pending_has_no_authorization",
            ),
            models.CheckConstraint(
                condition=~Q(status="authorized") | (
                    Q(authorized_at__isnull=False) & ~Q(authorized_via="")
                ),
                name="device_authorized_has_proof",
            ),
            models.CheckConstraint(
                condition=~Q(status="deactivated") | Q(deactivated_at__isnull=False),
                name="device_deactivated_has_time",
            ),
            models.UniqueConstraint(
                fields=["business"],
                condition=Q(authorized_via="first_device"),
                name="one_first_device_per_business",
            ),
            models.CheckConstraint(
                condition=Q(pairing_code_hash="") | Q(pairing_code_expires_at__isnull=False),
                name="device_pairing_code_has_expiry",
            ),
            models.CheckConstraint(
                condition=Q(status="pending") | Q(pairing_code_hash=""),
                name="device_pairing_code_only_when_pending",
            ),
        ]

    def __str__(self):
        return f"{self.name} ({self.status})"    
    
    


class AuthToken(BaseModel):
    """One login token handed to the app (Decision: database tokens).

    Only a SHA-256 fingerprint of the token is stored, never the token. The
    device_id is what the app claimed at login. It is NOT a link to Device,
    because a brand-new device has no Device row yet. The server looks the
    device up from the database on every request, so the access level always
    follows the device's current status and is never stored here.
    """

    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="auth_tokens"
    )
    token_hash = models.CharField(max_length=64, unique=True)
    device_id = models.UUIDField()
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=Q(token_hash__regex=r"^[0-9a-f]{64}$"),
                name="auth_token_hash_is_sha256_hex",
            ),
        ]

    def __str__(self):
        return f"Login token for user {self.user_id}"    