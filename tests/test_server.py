import http.cookiejar
import json
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import (
    HTTPCookieProcessor,
    HTTPRedirectHandler,
    Request,
    build_opener,
)
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import server


class StopRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class StoryKeepServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.StoryKeepHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        server.SESSIONS.clear()
        server.OAUTH_STATES.clear()
        cookie_jar = http.cookiejar.CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(cookie_jar))
        self.no_redirect = build_opener(
            HTTPCookieProcessor(cookie_jar),
            StopRedirectHandler(),
        )

    def test_password_form_is_not_served(self):
        with self.opener.open(self.base_url + "/") as response:
            page = response.read().decode("utf-8")
        self.assertIn("Continue with Meta", page)
        self.assertIn('id="demo-login"', page)
        self.assertIn("No password is entered or stored", page)
        self.assertNotIn('type="password"', page)
        self.assertNotIn('name="password"', page)

    def test_missing_meta_configuration_is_reported(self):
        with patch.object(server, "oauth_is_configured", return_value=False):
            with self.opener.open(self.base_url + "/api/session") as response:
                session = json.load(response)
            self.assertFalse(session["authenticated"])
            self.assertFalse(session["oauthConfigured"])
            with self.assertRaises(HTTPError) as error:
                self.opener.open(self.base_url + "/auth/login")
        self.assertEqual(error.exception.code, 503)

    def test_callback_requires_browser_bound_oauth_state(self):
        response_url = self.base_url + "/auth/callback?state=forged&code=unused"
        with self.opener.open(response_url) as response:
            self.assertEqual(urlparse(response.geturl()).query, "error=state")

    def test_logout_requires_csrf_token_and_clears_session_cookie(self):
        sid = "test-session-id"
        csrf = "test-csrf-token"
        server.SESSIONS[sid] = {
            "user": {"username": "demo_account"},
            "csrf_token": csrf,
            "expires_at": time.time() + 60,
        }
        request = Request(
            self.base_url + "/api/logout",
            data=json.dumps({"csrfToken": "wrong"}).encode(),
            headers={"Cookie": f"storykeep_session={sid}"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as error:
            self.opener.open(request)
        self.assertEqual(error.exception.code, 403)
        self.assertIn(sid, server.SESSIONS)

        request = Request(
            self.base_url + "/api/logout",
            data=json.dumps({"csrfToken": csrf}).encode(),
            headers={"Cookie": f"storykeep_session={sid}"},
            method="POST",
        )
        with self.opener.open(request) as response:
            self.assertTrue(json.load(response)["ok"])
            self.assertIn("Max-Age=0", response.headers["Set-Cookie"])
        self.assertNotIn(sid, server.SESSIONS)

    def test_oauth_callback_keeps_tokens_server_side_and_stories_are_account_scoped(self):
        old_config = (
            server.APP_ID,
            server.APP_SECRET,
            server.CONFIG_ID,
            server.REDIRECT_URI,
        )
        server.APP_ID = "test-app-id"
        server.APP_SECRET = "test-app-secret"
        server.CONFIG_ID = "test-config"
        server.REDIRECT_URI = self.base_url + "/auth/callback"

        try:
            login = Request(self.base_url + "/auth/login")
            with self.assertRaises(HTTPError) as login_response:
                self.no_redirect.open(login)
            authorization_url = login_response.exception.headers["Location"]
            state = parse_qs(urlparse(authorization_url).query)["state"][0]

            def fake_meta_request(url, data=None):
                if "/oauth/access_token" in url:
                    return {"access_token": "server-only-token", "expires_in": 3600}
                return {"data": []}

            def fake_graph_get(path, params):
                if path == "me/accounts":
                    self.assertEqual(params["access_token"], "server-only-token")
                    return {
                        "data": [
                            {
                                "id": "page-id",
                                "name": "Page",
                                "instagram_business_account": {
                                    "id": "123456789",
                                    "username": "demo_account",
                                },
                            }
                        ]
                    }
                self.assertEqual(path, "123456789/stories")
                self.assertEqual(params["access_token"], "server-only-token")
                return {
                    "data": [
                        {
                            "id": "story-id",
                            "media_type": "IMAGE",
                            "media_url": "https://cdn.example.test/story.jpg",
                        }
                    ]
                }

            with patch.object(server, "meta_request", side_effect=fake_meta_request), patch.object(
                server, "graph_get", side_effect=fake_graph_get
            ):
                callback = Request(
                    self.base_url + "/auth/callback?" + urlencode({"state": state, "code": "test-code"})
                )
                with self.opener.open(callback) as response:
                    self.assertEqual(urlparse(response.geturl()).query, "connected=1")

                with self.opener.open(self.base_url + "/api/session") as response:
                    session = json.load(response)
                self.assertTrue(session["authenticated"])
                self.assertEqual(session["user"]["username"], "demo_account")
                self.assertNotIn("access_token", session)

                with self.opener.open(self.base_url + "/api/stories") as response:
                    stories = json.load(response)["stories"]
                self.assertEqual(stories[0]["id"], "story-id")
                self.assertEqual(stories[0]["type"], "image")
        finally:
            (
                server.APP_ID,
                server.APP_SECRET,
                server.CONFIG_ID,
                server.REDIRECT_URI,
            ) = old_config


if __name__ == "__main__":
    unittest.main()
