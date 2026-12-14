import json
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from server import create_server, is_valid_envelope, is_valid_room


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


class ServerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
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
        request = Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                "Origin": self.base_url,
            },
        )
        with urlopen(request, timeout=3) as response:
            return json.loads(response.read())

    def test_server_serves_app_with_security_headers(self):
        with urlopen(self.base_url, timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertIn("Content-Security-Policy", response.headers)
            self.assertIn(b"CipherChat", response.read())

    def test_health_check_endpoint(self):
        with urlopen(f"{self.base_url}/healthz", timeout=3) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), b"ok\n")

    def test_encrypted_messages_are_relayed_only_to_room_members(self):
        room = f"test-{threading.get_ident()}"
        first = self.post_json("/api/join", {"room": room})
        second = self.post_json("/api/join", {"room": room})
        envelope = {
            "type": "message",
            "iv": "AAAAAAAAAAAAAAAA",
            "ciphertext": "AQIDBA==",
        }
        self.post_json("/api/send", {
            "room": room,
            "clientId": first["clientId"],
            **envelope,
        })

        query = (
            f"/api/poll?room={room}&after={second['cursor']}"
        )
        request = Request(
            f"{self.base_url}{query}",
            headers={"X-Chat-Client": second["clientId"]},
        )
        with urlopen(request, timeout=3) as response:
            delivered = json.loads(response.read())
        self.assertEqual(delivered["count"], 2)
        self.assertEqual(delivered["messages"][0]["envelope"], envelope)

        self.post_json("/api/leave", {"room": room, "clientId": first["clientId"]})
        self.post_json("/api/leave", {"room": room, "clientId": second["clientId"]})

    def test_cross_origin_room_creation_is_rejected(self):
        request = Request(
            f"{self.base_url}/api/join",
            data=b'{"room":"blocked-room"}',
            headers={
                "Content-Type": "application/json",
                "Origin": "https://attacker.example",
            },
        )
        with self.assertRaises(HTTPError) as error:
            urlopen(request, timeout=3)
        self.assertEqual(error.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
