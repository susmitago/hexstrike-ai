import unittest

from flask import Flask, jsonify

from hexstrike_auth import is_loopback, protect, require_safe_bind


def client(token):
    app = Flask(__name__)
    protect(app, token)
    app.add_url_rule("/health", view_func=lambda: jsonify(ok=True), endpoint="health")
    app.add_url_rule("/api/command", view_func=lambda: jsonify(ok=True), endpoint="command", methods=["POST"])
    return app.test_client()


class AuthTest(unittest.TestCase):
    def test_token_is_required_except_for_health(self):
        api = client("s3cret")
        self.assertEqual(api.get("/health").status_code, 200)
        for header in (None, "", "Bearer", "Bearer wrong", "Basic s3cret", "Bearer s3cr\u00e9t"):
            headers = {} if header is None else {"Authorization": header}
            self.assertEqual(api.post("/api/command", headers=headers).status_code, 401, header)
        self.assertEqual(api.post("/api/command", headers={"Authorization": "Bearer s3cret"}).status_code, 200)

    def test_no_token_keeps_local_use_unchanged(self):
        self.assertEqual(client("").post("/api/command").status_code, 200)

    def test_only_loopback_without_a_token(self):
        for host in ("127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost"):
            self.assertTrue(is_loopback(host), host)
            require_safe_bind(host, "")
        for host in ("0.0.0.0", "::", "", "192.168.1.5", "example.com"):
            self.assertFalse(is_loopback(host), host)
            with self.assertRaises(SystemExit):
                require_safe_bind(host, "")
            require_safe_bind(host, "s3cret")


if __name__ == "__main__":
    unittest.main()
