from rest_framework.test import APISimpleTestCase


class PingTests(APISimpleTestCase):
    """The ping uses no database."""

    def test_ping_answers_ok(self):
        response = self.client.get("/api/ping/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    def test_ping_refuses_other_methods(self):
        response = self.client.post("/api/ping/")
        self.assertEqual(response.status_code, 405)