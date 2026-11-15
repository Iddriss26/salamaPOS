from django.test import SimpleTestCase

from core.phone import (
    ENABLED_REGIONS,
    InvalidPhoneNumber,
    format_for_display,
    normalize_phone,
)


class NormalizePhoneTests(SimpleTestCase):
    """Pure logic tests: no database is used."""

    def assertRejected(self, region, typed):
        with self.assertRaises(InvalidPhoneNumber):
            normalize_phone(region, typed)

    def test_only_tanzania_is_enabled_for_now(self):
        self.assertEqual(ENABLED_REGIONS, ("TZ",))

    def test_accepts_the_remaining_digits_after_the_country_code(self):
        self.assertEqual(normalize_phone("TZ", "788 888 888"), "+255788888888")

    def test_accepts_a_leading_zero_and_ignores_spaces(self):
        for typed in ("0788 888 888", "0788888888", "  0788  888 888 "):
            with self.subTest(typed=typed):
                self.assertEqual(normalize_phone("TZ", typed), "+255788888888")

    def test_rejects_landlines(self):
        for typed in ("022 123 4567", "22 123 4567"):
            with self.subTest(typed=typed):
                self.assertRejected("TZ", typed)

    def test_rejects_a_plus_or_double_zero_prefix(self):
        for typed in ("+255 788 888 888", "00255788888888"):
            with self.subTest(typed=typed):
                self.assertRejected("TZ", typed)

    def test_rejects_a_country_code_typed_without_a_plus(self):
        self.assertRejected("TZ", "255788888888")

    def test_rejects_anything_but_digits_and_spaces(self):
        for typed in ("abc", "0788-888-888", "(0788) 888888", "0788 888 88a"):
            with self.subTest(typed=typed):
                self.assertRejected("TZ", typed)

    def test_rejects_wrong_lengths(self):
        for typed in ("0788 888", "0788 888 8888", "7"):
            with self.subTest(typed=typed):
                self.assertRejected("TZ", typed)

    def test_rejects_a_country_that_is_not_enabled(self):
        self.assertRejected("KE", "0712 345 678")

    def test_rejects_empty_input(self):
        for typed in ("", "   ", None):
            with self.subTest(typed=typed):
                self.assertRejected("TZ", typed)

    def test_error_messages_never_repeat_the_number(self):
        for typed in ("0788 888", "22 123 4567", "0788-888-888"):
            with self.subTest(typed=typed):
                with self.assertRaises(InvalidPhoneNumber) as caught:
                    normalize_phone("TZ", typed)
                message = str(caught.exception)
                for fragment in ("888", "123", "4567"):
                    self.assertNotIn(fragment, message)


class FormatForDisplayTests(SimpleTestCase):
    def test_shows_the_local_way_of_writing(self):
        self.assertEqual(format_for_display("+255788888888"), "0788 888 888")
        