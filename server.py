import base64
import binascii
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "3000"))
MAX_BODY_BYTES = 32 * 1024
MAX_CIPHERTEXT_LENGTH = 30 * 1024
MAX_MESSAGES_PER_WINDOW = 20
MESSAGE_WINDOW_SECONDS = 10
POLL_TIMEOUT_SECONDS = 20
ROOM_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,40}$")
CLIENT_PATTERN = re.compile(r"^[a-f0-9]{32}$")
PUBLIC_DIRECTORY = Path(__file__).parent / "public"
configured_origins = {
    origin.strip()
    for origin in os.environ.get("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
}
render_origin = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
ALLOWED_ORIGINS = configured_origins or ({render_origin} if render_origin else None)


class RoomState:
    def __init__(self):
        self.condition = threading.Condition()
        self.clients = {}
        self.messages = deque(maxlen=500)
        self.sequence = 0


rooms = {}
rooms_lock = threading.Lock()


def is_valid_room(room):
    return isinstance(room, str) and ROOM_PATTERN.fullmatch(room) is not None


def is_valid_client(client_id):
    return isinstance(client_id, str) and CLIENT_PATTERN.fullmatch(client_id) is not None


def is_valid_envelope(envelope):
    if not isinstance(envelope, dict) or envelope.get("type") != "message":
        return False
    iv = envelope.get("iv")
    ciphertext = envelope.get("ciphertext")
    if not isinstance(iv, str) or re.fullmatch(r"[A-Za-z0-9+/]{16}", iv) is None:
        return False
    if not isinstance(ciphertext, str) or not ciphertext or len(ciphertext) > MAX_CIPHERTEXT_LENGTH:
        return False
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", ciphertext) is None:
        return False
    try:
        return len(base64.b64decode(iv, validate=True)) == 12 and bool(
            base64.b64decode(ciphertext, validate=True)
        )
    except (ValueError, binascii.Error):
        return False


def same_origin(handler):
    origin = handler.headers.get("Origin")
    if not origin:
        return False
    if ALLOWED_ORIGINS is not None:
        return origin in ALLOWED_ORIGINS

    parsed = urlsplit(origin)
    forwarded_protocol = handler.headers.get("X-Forwarded-Proto", "http").split(",", 1)[0].strip()
    return (
        parsed.scheme == forwarded_protocol
        and parsed.scheme in ("http", "https")
        and parsed.netloc.casefold() == handler.headers.get("Host", "").casefold()
        and not parsed.path
        and not parsed.query
        and not parsed.fragment
    )


def join_room(room_name):
    with rooms_lock:
        room = rooms.setdefault(room_name, RoomState())
        with room.condition:
            client_id = secrets.token_hex(16)
            room.clients[client_id] = deque()
            return client_id, room.sequence, len(room.clients)


def leave_room(room_name, client_id):
    with rooms_lock:
        room = rooms.get(room_name)
        if room is None:
            return 0
        with room.condition:
            room.clients.pop(client_id, None)
            count = len(room.clients)
            room.condition.notify_all()
        if count == 0:
            rooms.pop(room_name, None)
        return count


class ChatRequestHandler(BaseHTTPRequestHandler):
    server_version = "CipherChat"
    sys_version = ""

    def log_message(self, _format, *_args):
        return

    def _send_bytes(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self' https: http://localhost:* "
            "http://127.0.0.1:*; "
            "style-src 'self'; script-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status, payload):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_BODY_BYTES:
            return None
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/api/poll":
            self._poll(parse_qs(parsed.query))
            return
        if parsed.path == "/healthz":
            self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
            return

        asset_name = {
            "/": "index.html",
            "/index.html": "index.html",
            "/styles.css": "styles.css",
            "/client.js": "client.js",
        }.get(parsed.path)
        if asset_name is None:
            self._send_json(404, {"error": "Not found"})
            return

        content_types = {
            "index.html": "text/html; charset=utf-8",
            "styles.css": "text/css; charset=utf-8",
            "client.js": "text/javascript; charset=utf-8",
        }
        try:
            body = (PUBLIC_DIRECTORY / asset_name).read_bytes()
        except OSError:
            self._send_json(500, {"error": "Unable to load the application"})
            return
        self._send_bytes(200, content_types[asset_name], body)

    def do_POST(self):
        parsed = urlsplit(self.path)
        if parsed.path not in ("/api/join", "/api/send", "/api/leave"):
            self._send_json(404, {"error": "Not found"})
            return
        if not same_origin(self):
            self._send_json(403, {"error": "Request origin is not allowed"})
            return

        payload = self._read_json()
        if payload is None:
            self._send_json(400, {"error": "Invalid request body"})
            return
        if parsed.path == "/api/join":
            self._join(payload)
        elif parsed.path == "/api/send":
            self._send_message(payload)
        else:
            self._leave(payload)

    def _join(self, payload):
        room_name = payload.get("room")
        if not is_valid_room(room_name):
            self._send_json(400, {"error": "Room name must be 3–40 letters, numbers, hyphens, or underscores"})
            return
        client_id, cursor, count = join_room(room_name)
        self._send_json(200, {"clientId": client_id, "cursor": cursor, "count": count})

    def _poll(self, query):
        room_name = query.get("room", [None])[0]
        client_id = self.headers.get("X-Chat-Client")
        raw_cursor = query.get("after", ["0"])[0]
        if not is_valid_room(room_name) or not is_valid_client(client_id):
            self._send_json(400, {"error": "Invalid room or client"})
            return
        try:
            cursor = int(raw_cursor)
        except ValueError:
            self._send_json(400, {"error": "Invalid message cursor"})
            return
        if cursor < 0:
            self._send_json(400, {"error": "Invalid message cursor"})
            return

        with rooms_lock:
            room = rooms.get(room_name)
        if room is None:
            self._send_json(403, {"error": "Room session has expired"})
            return

        deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
        response_payload = None
        with room.condition:
            if client_id not in room.clients:
                response_payload = (403, {"error": "Room session has expired"})
            else:
                while room.sequence <= cursor and client_id in room.clients:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    room.condition.wait(remaining)

                if client_id not in room.clients:
                    response_payload = (403, {"error": "Room session has expired"})
                else:
                    messages = [
                        {"sequence": sequence, "envelope": envelope}
                        for sequence, envelope in room.messages
                        if sequence > cursor
                    ]
                    oldest_sequence = room.messages[0][0] if room.messages else room.sequence + 1
                    response_payload = (200, {
                        "messages": messages,
                        "count": len(room.clients),
                        "missed": cursor < oldest_sequence - 1,
                    })
        status, body = response_payload
        try:
            self._send_json(status, body)
        except (BrokenPipeError, ConnectionResetError):
            leave_room(room_name, client_id)

    def _send_message(self, payload):
        room_name = payload.get("room")
        client_id = payload.get("clientId")
        envelope = {
            "type": payload.get("type"),
            "iv": payload.get("iv"),
            "ciphertext": payload.get("ciphertext"),
        }
        if not is_valid_room(room_name) or not is_valid_client(client_id):
            self._send_json(400, {"error": "Invalid room or client"})
            return
        if not is_valid_envelope(envelope):
            self._send_json(400, {"error": "Invalid encrypted message"})
            return

        with rooms_lock:
            room = rooms.get(room_name)
        if room is None:
            self._send_json(403, {"error": "Room session has expired"})
            return

        now = time.monotonic()
        with room.condition:
            timestamps = room.clients.get(client_id)
            if timestamps is None:
                self._send_json(403, {"error": "Room session has expired"})
                return
            while timestamps and now - timestamps[0] >= MESSAGE_WINDOW_SECONDS:
                timestamps.popleft()
            if len(timestamps) >= MAX_MESSAGES_PER_WINDOW:
                self._send_json(429, {"error": "You are sending messages too quickly"})
                return
            timestamps.append(now)
            room.sequence += 1
            room.messages.append((room.sequence, envelope))
            room.condition.notify_all()
        self._send_json(200, {"ok": True})

    def _leave(self, payload):
        room_name = payload.get("room")
        client_id = payload.get("clientId")
        if not is_valid_room(room_name) or not is_valid_client(client_id):
            self._send_json(400, {"error": "Invalid room or client"})
            return
        count = leave_room(room_name, client_id)
        self._send_json(200, {"ok": True, "count": count})


class ChatHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_server(host=HOST, port=PORT):
    if host not in ("127.0.0.1", "localhost", "::1") and ALLOWED_ORIGINS is None:
        raise ValueError("Set ALLOWED_ORIGINS before binding the server to a non-loopback host")
    return ChatHTTPServer((host, port), ChatRequestHandler)


if __name__ == "__main__":
    server = create_server()
    print(f"CipherChat listening on http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
