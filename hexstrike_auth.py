"""Access control for the HexStrike API server.

The API runs commands on this machine, so it is only reachable from this machine unless
a token is set. With a token, every request except the health check has to carry it.
"""

import hmac
import ipaddress

from flask import Flask, jsonify, request

TOKEN_ENV = "HEXSTRIKE_API_TOKEN"
PUBLIC_ENDPOINTS = frozenset({"/health"})


def is_loopback(host: str) -> bool:
    """Whether a server bound to host only accepts connections from this machine."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def require_safe_bind(host: str, token: str) -> None:
    """Refuse to expose the API to other machines without a token."""
    if not token and not is_loopback(host):
        raise SystemExit(
            f"Refusing to listen on {host}: anyone who can reach it could run commands here. "
            f"Set {TOKEN_ENV}, or use --host 127.0.0.1."
        )


def protect(app: Flask, token: str) -> None:
    """Require "Authorization: Bearer <token>" on every endpoint that is not public."""

    @app.before_request
    def check_token():
        if not token or request.path in PUBLIC_ENDPOINTS:
            return None
        scheme, _, given = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == "bearer" and hmac.compare_digest(given.strip().encode(), token.encode()):
            return None
        return jsonify({"error": "Unauthorized", "success": False}), 401
