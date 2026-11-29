import io
import unittest
from email.message import Message
from urllib.error import HTTPError

from lido_orchestrator.github_transport import GitHubReadOnlyTransport


class Response:
    status = 200
    headers = Message()
    def __init__(self, body=b'{"ok":true}'):
        self.body, self.closed = body, False
    def read(self, n=-1):
        return self.body[:n]
    def close(self): self.closed = True


class Opener:
    def __init__(self, response=None): self.response, self.request = response or Response(), None
    def open(self, request, timeout): self.request = request; return self.response


class GitHubTransportTests(unittest.TestCase):
    def test_pins_host_get_auth_and_api_headers(self):
        opener = Opener()
        response = GitHubReadOnlyTransport("secret-token", opener=opener)("/repos/a/b/pulls/4", timeout_seconds=2)
        self.assertEqual(response.json(), {"ok": True})
        self.assertEqual(opener.request.full_url, "https://api.github.com/repos/a/b/pulls/4")
        self.assertEqual(opener.request.get_method(), "GET")
        self.assertEqual(opener.request.get_header("Authorization"), "Bearer secret-token")
        self.assertNotIn("secret-token", repr(response.__dict__))

    def test_rejects_redirect_and_bounds_response(self):
        opener = Opener(Response(b'{"leak":true}')); opener.response.status = 302
        result = GitHubReadOnlyTransport("token", opener=opener)("/repos/a/b", timeout_seconds=1)
        self.assertEqual(result.status_code, 302)
        self.assertTrue(opener.response.closed)
        with self.assertRaises(ValueError): result.json()
        large = GitHubReadOnlyTransport("token", opener=Opener(Response(b" " * 1025)), max_response_bytes=1024)("/repos/a/b", timeout_seconds=1)
        with self.assertRaises(ValueError): large.json()

    def test_rejects_non_relative_paths_and_bad_token(self):
        transport = GitHubReadOnlyTransport("token", opener=Opener())
        for path in ("//evil.test/x", "https://evil.test", "/\\evil"):
            with self.assertRaises(ValueError): transport(path, timeout_seconds=1)
        with self.assertRaises(ValueError): GitHubReadOnlyTransport("bad\ntoken")
        with self.assertRaises(ValueError): transport("/repos/a/b", timeout_seconds=301)

    def test_closes_response_and_normalizes_timeout(self):
        response = Response()
        GitHubReadOnlyTransport("token", opener=Opener(response))("/repos/a/b", timeout_seconds=1)
        self.assertTrue(response.closed)
        class Slow:
            def open(self, request, timeout): raise TimeoutError("private details")
        timed_out = GitHubReadOnlyTransport("token", opener=Slow())("/repos/a/b", timeout_seconds=1)
        with self.assertRaisesRegex(ValueError, "rejected"): timed_out.json()
        self.assertEqual(408, timed_out.status_code)
        malformed = Response(b"<html>not json</html>")
        captured = GitHubReadOnlyTransport("token", opener=Opener(malformed))("/repos/a/b", timeout_seconds=1)
        self.assertTrue(malformed.closed)
        with self.assertRaisesRegex(ValueError, "rejected"): captured.json()


if __name__ == "__main__": unittest.main()
