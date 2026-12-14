import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import Mock, patch

import server
from server import (
    create_server,
    hash_password,
    is_valid_envelope,
    is_valid_key_envelope,
    is_valid_private_key_envelope,
    is_valid_public_key,
    is_valid_room,
    verify_password,
)


class ServerValidationTests(unittest.TestCase):
    def test_room_name_is_bounded_and_url_safe(self):
        self.assertTrue(is_valid_room("team-chat_2"))
        self.assertFalse(is_valid_room("ab"))
        self.assertFalse(is_valid_room("room name"))
        self.assertFalse(is_valid_room("x" * 41))

    def test_only_valid_encrypted_envelopes_are_accepted(self):
        self.assertTrue(is_valid_envelope({
            "type": "message",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "AQIDBA==",
        }))
        self.assertFalse(is_valid_envelope({
            "type": "message",
            "iv": "short",
            "ciphertext": "AQIDBA==",
        }))
        self.assertFalse(is_valid_envelope({
            "type": "message",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "not valid!",
        }))

    def test_account_key_material_is_validated(self):
        public_key = {
            "kty": "EC",
            "crv": "P-256",
            "x": "A" * 43,
            "y": "B" * 43,
        }
        key_envelope = {
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
        }
        self.assertTrue(is_valid_public_key(public_key))
        self.assertFalse(is_valid_public_key({**public_key, "crv": "P-384"}))
        self.assertFalse(is_valid_public_key({**public_key, "d": "private-key-material"}))
        self.assertTrue(is_valid_key_envelope(key_envelope))
        self.assertFalse(is_valid_key_envelope({**key_envelope, "iv": "bad"}))
        self.assertTrue(is_valid_private_key_envelope({
            **key_envelope,
            "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
        }))
        self.assertFalse(is_valid_private_key_envelope(key_envelope))

    def test_passwords_use_salted_pbkdf2_hashes(self):
        salt, password_hash = hash_password("a sufficiently long password")
        self.assertNotEqual(password_hash, "a sufficiently long password")
        self.assertTrue(verify_password("a sufficiently long password", salt, password_hash))
        self.assertFalse(verify_password("a different long password", salt, password_hash))


class MessageStoreTests(unittest.TestCase):
    def test_sqlite_history_survives_store_recreation(self):
        envelope = {
            "type": "message",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "AQIDBA==",
        }
        with tempfile.TemporaryDirectory() as directory:
            database_url = f"sqlite:///{Path(directory) / 'messages.db'}"
            first_store = server.MessageStore(database_url)
            first_store.initialize()
            first_store.add_message("persistent-room", envelope)

            second_store = server.MessageStore(database_url)
            second_store.initialize()
            messages = second_store.get_messages("persistent-room", 0)

        self.assertEqual(messages[0]["envelope"], envelope)

    def test_account_and_session_persist_across_store_recreation(self):
        with tempfile.TemporaryDirectory() as directory:
            database_url = f"sqlite:///{Path(directory) / 'accounts.db'}"
            first_store = server.MessageStore(database_url)
            first_store.initialize()
            salt, password_hash = hash_password("a sufficiently long account password")
            user_id = first_store.create_user(
                "persistent_user",
                None,
                salt,
                password_hash,
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "A" * 43,
                    "y": "B" * 43,
                },
                "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
                "AAAAAAAAAAAAAAAA",
                "AAAAAAAAAAAAAAAAAAAAAA==",
                email_verified=True,
            )
            token_hash = "a" * 64
            first_store.create_session(token_hash, user_id, 4_102_444_800)

            second_store = server.MessageStore(database_url)
            second_store.initialize()
            user = second_store.get_session_user(token_hash)

        self.assertEqual(user["username"], "persistent_user")
        self.assertTrue(user["emailVerified"])


class ServerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server.message_store = server.MessageStore("sqlite:///:memory:")
        cls.server = create_server("127.0.0.1", 0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def post_json(self, path, payload):
        result, _headers = self.post_json_with_headers(path, payload)
        return result

    def post_json_with_headers(self, path, payload, cookie=None, origin=None):
        headers = {
            "Content-Type": "application/json",
            "Origin": origin or self.base_url,
        }
        if cookie:
            headers["Cookie"] = cookie
        request = Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode(),
            headers=headers,
        )
        with urlopen(request, timeout=3) as response:
            return json.loads(response.read()), response.headers

    def get_json(self, path, cookie=None):
        headers = {"Cookie": cookie} if cookie else {}
        request = Request(f"{self.base_url}{path}", headers=headers)
        with urlopen(request, timeout=3) as response:
            return json.loads(response.read())

    def register_user(self, username):
        result, headers = self.post_json_with_headers("/api/register", {
            "username": username,
            "email": None,
            "password": "a sufficiently long account password",
            "publicKey": {
                "kty": "EC",
                "crv": "P-256",
                "x": "A" * 43,
                "y": "B" * 43,
            },
            "privateKeyEnvelope": {
                "iv": "AAAAAAAAAAAAAAAA",
                "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
                "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
            },
        })
        return result["user"], headers["Set-Cookie"].split(";", 1)[0]

    def test_server_serves_app_with_security_headers(self):
        with urlopen(self.base_url, timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertIn("Content-Security-Policy", response.headers)
            self.assertIn(b"Chad Chat", response.read())
        with urlopen(f"{self.base_url}/brand-mark.svg", timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers.get_content_type(), "image/svg+xml")
            self.assertIn(b"<svg", response.read())

    def test_health_check_endpoint(self):
        with urlopen(f"{self.base_url}/healthz", timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"ok\n")

    def test_registration_reports_existing_username_and_email(self):
        username = f"duplicate{threading.get_ident()}"
        self.register_user(username)
        account_keys = {
            "publicKey": {
                "kty": "EC",
                "crv": "P-256",
                "x": "A" * 43,
                "y": "B" * 43,
            },
            "privateKeyEnvelope": {
                "iv": "AAAAAAAAAAAAAAAA",
                "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
                "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
            },
        }

        with self.assertRaises(HTTPError) as error:
            self.post_json("/api/register", {
                "username": username.upper(),
                "email": None,
                "password": "a sufficiently long account password",
                **account_keys,
            })
        self.assertEqual(error.exception.code, 409)
        self.assertIn("Username already exists", error.exception.read().decode())

        email = f"{username}@example.test"
        with patch.dict(os.environ, {
            "SMTP_HOST": "smtp.example.test",
            "SMTP_FROM": "noreply@example.test",
            "APP_BASE_URL": self.base_url,
        }):
            with patch.object(server, "send_account_email"):
                self.post_json("/api/register", {
                    "username": f"emailowner{threading.get_ident()}",
                    "email": email,
                    "password": "a sufficiently long account password",
                    **account_keys,
                })
            with patch.dict(os.environ, {"SMTP_HOST": "", "SMTP_FROM": ""}):
                with self.assertRaises(HTTPError) as error:
                    self.post_json("/api/register", {
                        "username": f"emailduplicate{threading.get_ident()}",
                        "email": email.upper(),
                        "password": "a sufficiently long account password",
                        **account_keys,
                    })
        self.assertEqual(error.exception.code, 409)
        self.assertIn("Email already exists", error.exception.read().decode())

    def test_accounts_friend_requests_and_encrypted_direct_chat(self):
        alice, alice_cookie = self.register_user(f"alice{threading.get_ident()}")
        bob, bob_cookie = self.register_user(f"bob{threading.get_ident()}")
        charlie, charlie_cookie = self.register_user(f"charlie{threading.get_ident()}")

        with self.assertRaises(HTTPError) as error:
            self.get_json("/api/friends")
        self.assertEqual(error.exception.code, 401)

        self.post_json_with_headers(
            "/api/friends/request",
            {"userId": bob["id"]},
            cookie=alice_cookie,
        )
        incoming = self.get_json("/api/friend-requests", cookie=bob_cookie)
        self.assertEqual(incoming["requests"][0]["username"], alice["username"])
        self.post_json_with_headers(
            "/api/friends/accept",
            {"requestId": incoming["requests"][0]["id"]},
            cookie=bob_cookie,
        )

        key_envelope = {
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
        }
        created = self.post_json_with_headers(
            "/api/chats/direct",
            {
                "friendId": bob["id"],
                "keyContext": "a" * 32,
                "keyEnvelopes": {
                    str(alice["id"]): key_envelope,
                    str(bob["id"]): key_envelope,
                },
            },
            cookie=alice_cookie,
        )[0]
        chat_id = created["chatId"]
        message = self.post_json_with_headers(
            "/api/chats/message",
            {
                "chatId": chat_id,
                "iv": "AAAAAAAAAAAAAAAA",
                "ciphertext": "AQIDBA==",
            },
            cookie=alice_cookie,
        )[0]
        self.assertGreater(message["messageId"], 0)
        history = self.get_json(
            f"/api/chats/messages?chatId={chat_id}&after=0",
            cookie=bob_cookie,
        )
        self.assertEqual(history["messages"][0]["senderId"], alice["id"])
        self.assertEqual(history["messages"][0]["ciphertext"], "AQIDBA==")
        with self.assertRaises(HTTPError) as error:
            self.get_json(
                f"/api/chats/messages?chatId={chat_id}&after=0",
                cookie=charlie_cookie,
            )
        self.assertEqual(error.exception.code, 403)

    def test_group_creation_requires_friendship_and_returns_member_chats(self):
        alice, alice_cookie = self.register_user(f"grouplead{threading.get_ident()}")
        bob, bob_cookie = self.register_user(f"groupbob{threading.get_ident()}")
        charlie, charlie_cookie = self.register_user(f"groupcharlie{threading.get_ident()}")
        for friend, cookie in ((bob, bob_cookie), (charlie, charlie_cookie)):
            self.post_json_with_headers(
                "/api/friends/request",
                {"userId": friend["id"]},
                cookie=alice_cookie,
            )
            request_list = self.get_json("/api/friend-requests", cookie=cookie)["requests"]
            self.post_json_with_headers(
                "/api/friends/accept",
                {"requestId": request_list[0]["id"]},
                cookie=cookie,
            )

        key_envelope = {
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
        }
        members = [alice, bob, charlie]
        result = self.post_json_with_headers(
            "/api/chats/group",
            {
                "name": "Planning",
                "memberIds": [bob["id"], charlie["id"]],
                "keyContext": "b" * 32,
                "keyEnvelopes": {str(member["id"]): key_envelope for member in members},
            },
            cookie=alice_cookie,
        )[0]
        self.assertEqual(self.get_json("/api/chats", cookie=bob_cookie)["chats"][0]["id"], result["chatId"])

    def test_ai_endpoint_uses_server_key_and_returns_reply(self):
        _user, cookie = self.register_user(f"aitest{threading.get_ident()}")
        response_body = json.dumps({
            "choices": [{"message": {"content": "Hello from AI"}}],
        }).encode()
        fake_response = Mock()
        fake_response.__enter__ = Mock(return_value=Mock(read=Mock(return_value=response_body)))
        fake_response.__exit__ = Mock(return_value=False)
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key", "OPENAI_MODEL": "test-model"}):
            with patch.object(server, "urlopen", return_value=fake_response) as openai_request:
                result, _headers = self.post_json_with_headers("/api/ai/personal", {
                    "text": "Hi",
                    "consent": True,
                }, cookie=cookie)
        self.assertEqual(result["reply"], "Hello from AI")
        request = openai_request.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.openai.com/v1/chat/completions")
        self.assertEqual(request.headers["Authorization"], "Bearer test-key")
        request_payload = json.loads(request.data)
        self.assertNotIn("test-key", request_payload)
        self.assertEqual(request_payload["messages"][-1]["content"], "Hi")
        self.assertEqual(request_payload["model"], "test-model")

    def test_ai_endpoint_requires_server_api_key(self):
        _user, cookie = self.register_user(f"aimissing{threading.get_ident()}")
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            with self.assertRaises(HTTPError) as error:
                self.post_json_with_headers("/api/ai/personal", {
                    "text": "Hi",
                    "consent": True,
                }, cookie=cookie)
        self.assertEqual(error.exception.code, 503)

    def test_personal_ai_requires_explicit_per_request_consent(self):
        _user, cookie = self.register_user(f"aiconsent{threading.get_ident()}")
        with self.assertRaises(HTTPError) as error:
            self.post_json_with_headers(
                "/api/ai/personal",
                {"text": "Private prompt", "consent": False},
                cookie=cookie,
            )
        self.assertEqual(error.exception.code, 400)
        with self.assertRaises(HTTPError) as error:
            self.post_json_with_headers(
                "/api/ai",
                {"text": "Private prompt", "consent": True},
                cookie=cookie,
            )
        self.assertEqual(error.exception.code, 404)

    def test_email_verification_and_password_reset_tokens(self):
        username = f"verified{threading.get_ident()}"
        with patch.dict(os.environ, {
            "SMTP_HOST": "smtp.example.test",
            "SMTP_FROM": "noreply@example.test",
            "APP_BASE_URL": self.base_url,
        }):
            with patch.object(server, "send_account_email") as send_email:
                result, _headers = self.post_json_with_headers("/api/register", {
                    "username": username,
                    "email": f"{username}@example.test",
                    "password": "a sufficiently long account password",
                    "publicKey": {
                        "kty": "EC",
                        "crv": "P-256",
                        "x": "A" * 43,
                        "y": "B" * 43,
                    },
                    "privateKeyEnvelope": {
                        "iv": "AAAAAAAAAAAAAAAA",
                        "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
                        "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
                    },
                })
                self.assertTrue(result["verificationRequired"])
                verification_body = send_email.call_args.args[2]
                verification_token = re.search(r"\?verify=([A-Za-z0-9_-]+)", verification_body).group(1)
                self.post_json("/api/email/verify", {"token": verification_token})

                with self.assertRaises(HTTPError) as error:
                    self.post_json("/api/login", {
                        "login": f"{username}@example.test",
                        "password": "wrong account password",
                    })
                self.assertEqual(error.exception.code, 401)

                self.post_json("/api/password-reset/request", {"email": f"{username}@example.test"})
                reset_body = send_email.call_args.args[2]
                reset_token = re.search(r"\?reset=([A-Za-z0-9_-]+)", reset_body).group(1)
                self.post_json("/api/password-reset/confirm", {
                    "token": reset_token,
                    "password": "a replacement account password",
                })
                result, _headers = self.post_json_with_headers("/api/login", {
                    "login": f"{username}@example.test",
                    "password": "a replacement account password",
                })
                self.assertEqual(result["user"]["username"], username)

    def test_google_sign_in_verifies_identity_and_creates_account(self):
        identity = {
            "sub": "google-user-123",
            "email": "google@example.test",
        }
        account_keys = {
            "publicKey": {
                "kty": "EC",
                "crv": "P-256",
                "x": "A" * 43,
                "y": "B" * 43,
            },
            "privateKeyEnvelope": {
                "iv": "AAAAAAAAAAAAAAAA",
                "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcY",
                "salt": "AAAAAAAAAAAAAAAAAAAAAA==",
            },
        }
        with patch.object(server, "verify_google_identity", return_value=identity):
            result, _headers = self.post_json_with_headers("/api/auth/google", {
                "credential": "test-token",
                "username": f"google{threading.get_ident()}",
                "password": "a sufficiently long account password",
                **account_keys,
            })
            same_account, _headers = self.post_json_with_headers("/api/auth/google", {
                "credential": "test-token",
                "username": "unused_username",
                "password": "a sufficiently long account password",
                **account_keys,
            })
            password_login, _headers = self.post_json_with_headers("/api/login", {
                "login": f"google{threading.get_ident()}",
                "password": "a sufficiently long account password",
            })
        self.assertEqual(result["user"]["id"], same_account["user"]["id"])
        self.assertEqual(result["user"]["id"], password_login["user"]["id"])

    def test_cross_origin_registration_is_rejected(self):
        request = Request(
            f"{self.base_url}/api/register",
            data=b'{}',
            headers={
                "Content-Type": "application/json",
                "Origin": "https://attacker.example",
            },
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        self.assertEqual(error.exception.code, 403)

    def test_legacy_anonymous_room_routes_are_disabled(self):
        with self.assertRaises(HTTPError) as error:
            self.post_json("/api/join", {"room": "legacy-room"})
        self.assertEqual(error.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
