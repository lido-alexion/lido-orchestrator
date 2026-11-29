"""Explicit, bounded, read-only GitHub REST transport.

Authentication is supplied by the invoking operator; this module never looks
for credentials. Redirects are rejected so credentials cannot cross hosts.
"""
from __future__ import annotations

import json
import math
import urllib.error
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubReadOnlyTransport:
    host = "api.github.com"

    def __init__(self, token: str, *, opener=None, max_response_bytes=2_000_000):
        if type(token) is not str or not token or len(token) > 1024 or any(c in token for c in "\r\n"):
            raise ValueError("operator-supplied GitHub token is required")
        if type(max_response_bytes) is not int or not 1024 <= max_response_bytes <= 10_000_000:
            raise ValueError("response size limit must be between 1 KiB and 10 MiB")
        self._token = token
        self._opener = opener or urllib.request.build_opener(_NoRedirect())
        self.max_response_bytes = max_response_bytes

    def __call__(self, path, *, timeout_seconds):
        if type(path) is not str or not path.startswith("/") or path.startswith("//") or "\\" in path:
            raise ValueError("GitHub path must be relative to the pinned API host")
        if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 300:
            raise ValueError("GitHub request timeout must be within 300 seconds")
        url = f"https://{self.host}{path}"
        req = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "lido-read-only-shadow-observer",
        }, method="GET")
        try:
            response = self._opener.open(req, timeout=timeout_seconds)
        except urllib.error.HTTPError as exc:
            response = exc
        except Exception as exc:
            reason = getattr(exc, "reason", None)
            classification = "timeout" if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError) else "transport_failure"
            return _Response(408 if classification == "timeout" else 599, {}, {"_transport_error": classification})
        status = getattr(response, "status", getattr(response, "code", None))
        headers = getattr(response, "headers", {})
        # Never follow redirects, even if a custom opener does so.
        try:
            if status is not None and 300 <= status < 400:
                return _Response(status, headers, {"_transport_error": "redirect_rejected"})
            raw = response.read(self.max_response_bytes + 1)
            if len(raw) > self.max_response_bytes:
                return _Response(status, headers, {"_transport_error": "response_too_large"})
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                body = {"_transport_error": "malformed_json"}
            return _Response(status, headers, body)
        except Exception as exc:
            reason = getattr(exc, "reason", None)
            timed_out = isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError)
            return _Response(408 if timed_out else 599, {}, {"_transport_error": "timeout" if timed_out else "response_read_failure"})
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


class _Response:
    def __init__(self, status_code, headers, body):
        self.status_code, self.headers, self._body = status_code, headers, body

    def json(self):
        if isinstance(self._body, dict) and self._body.get("_transport_error"):
            raise ValueError("provider response rejected")
        return self._body
