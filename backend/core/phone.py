"""Phone number rules shared by every SalamaPOS app.

Login is by phone number. The user picks a country, the screen shows its
country code, and the user types only the remaining digits. The server
turns that into one stored form (E.164, for example +255788888888).

Only this file may import the phonenumbers library, so the library can be
replaced in one place. Phone numbers are personal data: never log them and
never put them inside error messages.
"""
import re

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat, PhoneNumberType

# Countries listed in the app are shown to everyone, but only these accept
# sign-ups. Decision: Tanzania first, other countries are added later.
ENABLED_REGIONS = ("TZ",)

_DIGITS_AND_SPACES = re.compile(r"^[0-9 ]+$")


class InvalidPhoneNumber(ValueError):
    """The typed number is not acceptable. The message is safe to show."""


def normalize_phone(region, typed):
    """Return the stored (E.164) form of a number typed for a country."""
    if region not in ENABLED_REGIONS:
        raise InvalidPhoneNumber("This country is not available yet.")

    typed = (typed or "").strip()
    if not typed:
        raise InvalidPhoneNumber("Enter your phone number.")
    if typed.startswith(("+", "00")):
        raise InvalidPhoneNumber(
            "Choose your country and type your number without the country code."
        )
    if not _DIGITS_AND_SPACES.match(typed):
        raise InvalidPhoneNumber("Use digits only.")

    digits = typed.replace(" ", "")
    try:
        number = phonenumbers.parse(digits, region)
    except NumberParseException:
        raise InvalidPhoneNumber("This is not a valid phone number.") from None

    # The digits must really be the national number (with or without the
    # leading 0). This rejects a country code typed without a plus sign.
    without_zero = digits[1:] if digits.startswith("0") else digits
    if without_zero != str(number.national_number):
        raise InvalidPhoneNumber("This is not a valid phone number.")

    is_mobile = phonenumbers.number_type(number) == PhoneNumberType.MOBILE
    if not phonenumbers.is_valid_number_for_region(number, region) or not is_mobile:
        raise InvalidPhoneNumber("Enter a valid mobile number.")

    return phonenumbers.format_number(number, PhoneNumberFormat.E164)


def format_for_display(stored):
    """Return a stored number the way people write it, e.g. 0788 888 888."""
    number = phonenumbers.parse(stored, None)
    return phonenumbers.format_number(number, PhoneNumberFormat.NATIONAL)