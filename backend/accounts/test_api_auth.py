"""Who is calling? and who may enter? (piece 2d-1)."""
from datetime import timedelta

from django.test import SimpleTestCase, TestCase
from django.utils import timezone
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.settings import api_settings
from rest_framework.test import APIRequestFactory
from rest_framework.views import APIView

from accounts.api_auth import TokenAuthentication
from accounts.api_permissions import HasFullAccess, HasSetupOrFullAccess
from accounts.login_service import login
from accounts.models import Business, Device, User
from accounts.tokens import TOKEN_LIFETIME, issue_token, revoke_token
from core.ids import new_uuid7

PASSWORD = "a-long-correct-password"


def describe(request):
    return {
        "user_id": str(request.user.id) if request.user is not None else None,
        "access": getattr(request.auth, "access", None),
        "user_is_none": request.user is None,
    }


class FullView(APIView):
    """Uses the project defaults."""

    def get(self, request):
        return Response(describe(request))


class SetupOkView(APIView):
    permission_classes = [HasSetupOrFullAccess]

    def get(self, request):
        return Response(describe(request))


class OpenView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        return Response(describe(request))


class ProjectDefaultsTests(SimpleTestCase):
    """No database is used."""

    def test_the_api_is_closed_by_default_and_speaks_only_json(self):
        self.assertEqual(
            api_settings.DEFAULT_AUTHENTICATION_CLASSES, [TokenAuthentication]
        )
        self.assertEqual(api_settings.DEFAULT_PERMISSION_CLASSES, [HasFullAccess])
        self.assertEqual(len(api_settings.DEFAULT_RENDERER_CLASSES), 1)
        self.assertEqual(
            api_settings.DEFAULT_RENDERER_CLASSES[0].format, "json"
        )
        self.assertEqual(len(api_settings.DEFAULT_PARSER_CLASSES), 1)
        self.assertEqual(
            api_settings.DEFAULT_PARSER_CLASSES[0].media_type, "application/json"
        )

    def test_nobody_is_none_and_not_an_anonymous_user(self):
        self.assertIsNone(api_settings.UNAUTHENTICATED_USER)
        self.assertIsNone(api_settings.UNAUTHENTICATED_TOKEN)


class WhoIsCallingTests(TestCase):
    """These use the temporary test database."""

    def setUp(self):
        self.factory = APIRequestFactory()
        self.now = timezone.now()
        self.shop = Business.objects.create(name="Shop")
        self.owner = User.objects.create_user(
            "0712 345 678", PASSWORD, full_name="Asha",
            business=self.shop, role="owner",
        )
        self.manager = User.objects.create_user(
            "0713 345 678", PASSWORD, full_name="Juma",
            business=self.shop, role="manager",
        )

    def make_device(self, status="authorized", shop=None, registered_by=None):
        shop = shop or self.shop
        data = {
            "business": shop, "name": "Phone", "platform": "android",
            "registered_by": registered_by or self.owner, "status": status,
        }
        if status == "authorized":
            data.update(authorized_at=self.now, authorized_via="owner_approval")
        if status == "deactivated":
            data.update(deactivated_at=self.now)
        return Device.objects.create(**data)

    def token_for(self, device_id, user=None, **kwargs):
        kwargs.setdefault("now", timezone.now())
        raw, row = issue_token(user=user or self.owner, device_id=device_id, **kwargs)
        return raw, row

    def call(self, view_class, header=None):
        extra = {} if header is None else {"HTTP_AUTHORIZATION": header}
        return view_class.as_view()(self.factory.get("/x/", **extra))

    def call_with(self, view_class, raw):
        return self.call(view_class, "Bearer " + raw)

    # ---- nobody ----

    def test_no_header_means_nobody_and_a_protected_view_says_401(self):
        response = self.call(FullView)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response["WWW-Authenticate"], "Bearer")

    def test_on_an_open_view_nobody_is_none_not_an_anonymous_user(self):
        response = self.call(OpenView)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data["user_is_none"])
        self.assertIsNone(response.data["access"])

    def test_another_scheme_counts_as_no_header(self):
        response = self.call(FullView, "Basic dXNlcjpwYXNz")
        self.assertEqual(response.status_code, 401)

    # ---- the access level follows the device, live ----

    def test_an_authorized_device_gets_full_access(self):
        device = self.make_device("authorized")
        raw, _ = self.token_for(device.id)
        response = self.call_with(FullView, raw)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["user_id"], str(self.owner.id))
        self.assertEqual(response.data["access"], "full")

    def test_the_keyword_may_be_written_in_any_case(self):
        device = self.make_device("authorized")
        raw, _ = self.token_for(device.id)
        self.assertEqual(self.call(FullView, "bearer " + raw).status_code, 200)

    def test_a_manager_is_known_as_the_manager(self):
        device = self.make_device("authorized")
        raw, _ = self.token_for(device.id, user=self.manager)
        response = self.call_with(FullView, raw)
        self.assertEqual(response.data["user_id"], str(self.manager.id))

    def test_a_new_device_gets_setup_access_only(self):
        raw, _ = self.token_for(new_uuid7())
        self.assertEqual(self.call_with(FullView, raw).status_code, 403)
        response = self.call_with(SetupOkView, raw)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["access"], "setup")

    def test_a_pending_device_gets_setup_access_only(self):
        device = self.make_device("pending")
        raw, _ = self.token_for(device.id)
        self.assertEqual(self.call_with(FullView, raw).status_code, 403)
        self.assertEqual(self.call_with(SetupOkView, raw).status_code, 200)

    def test_the_same_token_gets_full_access_once_the_device_is_authorized(self):
        device = self.make_device("pending")
        raw, _ = self.token_for(device.id)
        self.assertEqual(self.call_with(FullView, raw).status_code, 403)
        Device.objects.filter(pk=device.pk).update(
            status="authorized", authorized_at=self.now,
            authorized_via="owner_approval",
        )
        self.assertEqual(self.call_with(FullView, raw).status_code, 200)

    # ---- refusals: all give one general answer ----

    def refusal_answers(self):
        """Make several different kinds of bad token and return their answers."""
        answers = {}
        good_device = self.make_device("authorized")

        answers["unknown token"] = self.call_with(FullView, "x" * 43)

        raw, row = self.token_for(good_device.id)
        revoke_token(row)
        answers["cancelled token"] = self.call_with(FullView, raw)

        raw, _ = self.token_for(
            good_device.id, now=self.now - TOKEN_LIFETIME - timedelta(days=1)
        )
        answers["expired token"] = self.call_with(FullView, raw)

        doomed = self.make_device("authorized")
        raw, _ = self.token_for(doomed.id)
        Device.objects.filter(pk=doomed.pk).update(
            status="deactivated", deactivated_at=self.now,
        )
        answers["deactivated device"] = self.call_with(FullView, raw)

        other_shop = Business.objects.create(name="Other Shop")
        other_owner = User.objects.create(
            phone_number="+255700000009", full_name="Other Owner",
            business=other_shop, role="owner",
        )
        foreign = self.make_device("authorized", other_shop, other_owner)
        raw, _ = self.token_for(foreign.id)
        answers["device of another shop"] = self.call_with(FullView, raw)

        raw, _ = self.token_for(good_device.id)
        User.objects.filter(pk=self.owner.pk).update(is_active=False)
        answers["deactivated person"] = self.call_with(FullView, raw)
        User.objects.filter(pk=self.owner.pk).update(is_active=True)

        raw, _ = self.token_for(good_device.id)
        Business.objects.filter(pk=self.shop.pk).update(is_active=False)
        answers["suspended shop"] = self.call_with(FullView, raw)
        return answers

    def test_every_kind_of_bad_token_gets_401(self):
        for label, response in self.refusal_answers().items():
            with self.subTest(case=label):
                self.assertEqual(response.status_code, 401)

    def test_every_kind_of_bad_token_gets_the_same_answer(self):
        bodies = {
            label: dict(response.data)
            for label, response in self.refusal_answers().items()
        }
        first = next(iter(bodies.values()))
        for label, body in bodies.items():
            with self.subTest(case=label):
                self.assertEqual(body, first)

    def test_a_wrong_looking_header_gets_401(self):
        raw, _ = self.token_for(self.make_device().id)
        bad_headers = [
            "Bearer", "Bearer " + raw + " extra", "Bearer a b c",
            "Bearer é", "Bearer " + raw[:-1], "Bearer " + raw + "x",
        ]
        for header in bad_headers:
            with self.subTest(header=header[:20]):
                self.assertEqual(self.call(FullView, header).status_code, 401)

    def test_a_bad_token_is_refused_even_on_an_open_looking_view(self):
        class AnyoneButChecksToken(APIView):
            permission_classes = [AllowAny]

            def get(self, request):
                return Response(describe(request))

        response = AnyoneButChecksToken.as_view()(
            self.factory.get("/x/", HTTP_AUTHORIZATION="Bearer " + "x" * 43)
        )
        self.assertEqual(response.status_code, 401)

    # ---- login and the check agree ----

    def test_a_token_from_login_works_on_the_next_request(self):
        device = self.make_device("authorized")
        result = login("TZ", "0712 345 678", PASSWORD, device.id)
        response = self.call_with(FullView, result.raw_token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["user_id"], str(self.owner.id))
        self.assertEqual(response.data["access"], result.access)

    def test_a_setup_token_from_login_is_setup_on_the_next_request(self):
        result = login("TZ", "0713 345 678", PASSWORD, new_uuid7())
        self.assertEqual(result.access, "setup")
        response = self.call_with(SetupOkView, result.raw_token)
        self.assertEqual(response.data["access"], "setup")