"""The master list of permissions (Decision 9).

Every action in SalamaPOS has a named permission, such as "sales.create".
Three kinds exist:
- OWNER_ONLY: only the owner holds these. They can never be granted.
- GRANTABLE: the owner may grant these to a manager. Off by default.
- STARTER: the owner may grant these to a manager. On in the starter preset.

The owner passes every check. A manager passes only the grants they hold.
This file is only the list. The check itself and the stored grants come in
later steps. An unknown name raises an error, so a typo can never quietly
grant or deny access.
"""
from dataclasses import dataclass
from enum import Enum


class Kind(str, Enum):
    OWNER_ONLY = "owner_only"
    GRANTABLE = "grantable"
    STARTER = "starter"


@dataclass(frozen=True)
class Permission:
    name: str
    kind: Kind
    description: str


class UnknownPermission(ValueError):
    """A permission name that is not in the master list."""


_OWNER_ONLY = [
    ("users.manage", "Invite, deactivate and reset managers; reassign roles"),
    ("permissions.manage", "Change what each manager may do"),
    ("devices.manage", "Authorize and deactivate devices, force-release leases"),
    ("audit.view", "Read the audit trail"),
    ("backups.manage", "Run, schedule and restore backups"),
    ("settings.manage", "Shop details, tax, receipts, operating hours, alerts"),
    ("subscription.manage", "Trial and subscription status"),
    ("ai.configure", "AI settings and access"),
]

_GRANTABLE = [
    ("products.edit_price", "Change selling prices"),
    ("products.view_cost", "See purchase cost; without it, costs stay pending"),
    ("products.archive", "Archive products"),
    ("inventory.adjust", "Record damage, expiry, loss and stock corrections"),
    ("inventory.stocktake_apply", "Apply stocktake differences"),
    ("sales.view_all", "See every cashier's sales"),
    ("sales.void", "Void a sale (a reversal, never a delete)"),
    ("sales.sell_on_credit", "Sell on credit to a registered customer"),
    ("payments.verify_mobile_money", "Verify mobile money payments"),
    ("returns.process", "Process returns, refunds and exchanges"),
    ("purchases.record_payment", "Record payments to suppliers"),
    ("expenses.view_all", "See all expenses"),
    ("expenses.void", "Void an expense"),
    ("reports.view_profit", "See profit, cost of goods sold and margins"),
    ("reports.export", "Export reports to PDF and Excel"),
    ("ai.use", "Ask the AI assistant"),
]

_STARTER = [
    ("products.view", "See products and stock levels"),
    ("products.create", "Create products (as Draft)"),
    ("products.edit", "Edit product details, but not prices"),
    ("inventory.receive_stock", "Record goods received"),
    ("inventory.stocktake_count", "Count stock"),
    ("sales.create", "Make sales"),
    ("sales.discount", "Apply discounts"),
    ("sales.view_own", "See own sales"),
    ("receipts.reprint", "Reprint receipts (never creates a sale)"),
    ("customers.view", "See customers"),
    ("customers.manage", "Create and edit customers"),
    ("customers.record_repayment", "Record customer repayments"),
    ("suppliers.view", "See suppliers"),
    ("suppliers.manage", "Create and edit suppliers"),
    ("purchases.create", "Record purchases"),
    ("expenses.record", "Record expenses"),
    ("reports.view_sales", "Sales and payment-method reports"),
    ("reports.view_inventory", "Inventory reports"),
    ("notifications.view", "See own notifications"),
]

PERMISSIONS = (
    *(Permission(n, Kind.OWNER_ONLY, d) for n, d in _OWNER_ONLY),
    *(Permission(n, Kind.GRANTABLE, d) for n, d in _GRANTABLE),
    *(Permission(n, Kind.STARTER, d) for n, d in _STARTER),
)

_BY_NAME = {p.name: p for p in PERMISSIONS}
if len(_BY_NAME) != len(PERMISSIONS):
    raise RuntimeError("Duplicate permission name in the master list.")

OWNER_ONLY_NAMES = frozenset(p.name for p in PERMISSIONS if p.kind is Kind.OWNER_ONLY)
GRANTABLE_NAMES = frozenset(p.name for p in PERMISSIONS if p.kind is not Kind.OWNER_ONLY)
STARTER_PRESET = frozenset(p.name for p in PERMISSIONS if p.kind is Kind.STARTER)


def get_permission(name):
    """Return the Permission for a name, or raise UnknownPermission."""
    try:
        return _BY_NAME[name]
    except KeyError:
        raise UnknownPermission(f"Unknown permission: {name!r}") from None


def is_known(name):
    return name in _BY_NAME


def is_grantable(name):
    """True if the owner may grant this permission to a manager."""
    return get_permission(name).kind is not Kind.OWNER_ONLY