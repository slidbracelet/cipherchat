import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import smtplib
import sqlite3
import threading
import time
from collections import deque
from contextlib import contextmanager
from http.cookies import CookieError, SimpleCookie
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request as URLRequest, urlopen


HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "3000"))
MAX_BODY_BYTES = 32 * 1024
MAX_CIPHERTEXT_LENGTH = 30 * 1024
MAX_AI_TEXT_LENGTH = 4000
MAX_MESSAGES_PER_WINDOW = 20
MESSAGE_WINDOW_SECONDS = 10
MAX_AI_REQUESTS_PER_WINDOW = 10
AI_REQUEST_WINDOW_SECONDS = 60
MAX_GROUP_MEMBERS = 100
SESSION_LIFETIME_SECONDS = 30 * 24 * 60 * 60
POLL_TIMEOUT_SECONDS = 20
POLL_BATCH_SIZE = 100
ROOM_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,40}$")
CLIENT_PATTERN = re.compile(r"^[a-f0-9]{32}$")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,32}$")
CHAT_ENVELOPE_PATTERN = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
PUBLIC_DIRECTORY = Path(__file__).parent / "public"
DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    f"sqlite:///{Path(__file__).with_name('cipherchat.db')}",
)
if os.environ.get("RENDER") == "true" and not os.environ.get("DATABASE_URL"):
    raise RuntimeError("Set DATABASE_URL to persistent PostgreSQL before deploying on Render.")
configured_origins = {
    origin.strip()
    for origin in os.environ.get("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
}
render_origin = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
ALLOWED_ORIGINS = configured_origins or ({render_origin} if render_origin else None)
logger = logging.getLogger("cipherchat")


class RoomState:
    def __init__(self):
        self.condition = threading.Condition()
        self.clients = {}
        self.ai_requests = {}


class DatabaseError(Exception):
    pass


class AIServiceError(Exception):
    pass


class AuthenticationServiceError(Exception):
    pass


class MessageStore:
    def __init__(self, database_url):
        self.database_url = database_url
        self.is_postgres = database_url.startswith(("postgres://", "postgresql://"))
        self.sqlite_path = None
        self.sqlite_connection = None
        self.sqlite_lock = threading.RLock()
        if not self.is_postgres:
            if not database_url.startswith("sqlite:///"):
                raise ValueError("DATABASE_URL must use PostgreSQL or sqlite:///")
            self.sqlite_path = database_url[len("sqlite:///"):]
            if self.sqlite_path == ":memory:":
                self.sqlite_connection = sqlite3.connect(":memory:", check_same_thread=False)

    @contextmanager
    def _connection(self):
        if self.is_postgres:
            try:
                import psycopg
            except ImportError as error:
                raise DatabaseError("Install the PostgreSQL driver to use DATABASE_URL.") from error
            try:
                with psycopg.connect(self.database_url) as connection:
                    yield connection
            except psycopg.Error as error:
                raise DatabaseError("PostgreSQL is unavailable.") from error
            return

        if self.sqlite_connection is not None:
            with self.sqlite_lock:
                try:
                    yield self.sqlite_connection
                    self.sqlite_connection.commit()
                except sqlite3.Error as error:
                    self.sqlite_connection.rollback()
                    raise DatabaseError("Local SQLite storage is unavailable.") from error
                except BaseException:
                    self.sqlite_connection.rollback()
                    raise
            return

        try:
            connection = sqlite3.connect(self.sqlite_path, timeout=10)
            try:
                with connection:
                    yield connection
            finally:
                connection.close()
        except sqlite3.Error as error:
            raise DatabaseError("Local SQLite storage is unavailable.") from error

    def _query(self, sql):
        return sql if self.is_postgres else sql.replace("%s", "?")

    def initialize(self):
        id_type = "BIGSERIAL PRIMARY KEY" if self.is_postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
        timestamp_type = "TIMESTAMPTZ" if self.is_postgres else "TEXT"
        boolean_type = "BOOLEAN" if self.is_postgres else "INTEGER"
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                f"""
                CREATE TABLE IF NOT EXISTS chat_messages (
                    id {id_type},
                    room_name VARCHAR(40) NOT NULL,
                    iv VARCHAR(16) NOT NULL,
                    ciphertext TEXT NOT NULL,
                    created_at {timestamp_type} NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS chat_messages_room_id_idx "
                "ON chat_messages (room_name, id)"
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS app_users (
                    id {id_type},
                    username VARCHAR(32) NOT NULL,
                    username_norm VARCHAR(32) NOT NULL UNIQUE,
                    email VARCHAR(254) UNIQUE,
                    password_salt VARCHAR(64) NOT NULL,
                    password_hash VARCHAR(256) NOT NULL,
                    public_key TEXT NOT NULL,
                    private_key_ciphertext TEXT NOT NULL,
                    private_key_iv VARCHAR(32) NOT NULL,
                    private_key_salt VARCHAR(64) NOT NULL,
                    ai_name VARCHAR(32) NOT NULL DEFAULT 'Your AI',
                    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
                    google_sub VARCHAR(255) UNIQUE,
                    created_at {timestamp_type} NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """.format(id_type=id_type, timestamp_type=timestamp_type)
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS app_sessions (
                    token_hash VARCHAR(64) PRIMARY KEY,
                    user_id BIGINT NOT NULL,
                    expires_at BIGINT NOT NULL
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS email_verification_tokens (
                    token_hash VARCHAR(64) PRIMARY KEY,
                    user_id BIGINT NOT NULL,
                    expires_at BIGINT NOT NULL
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    token_hash VARCHAR(64) PRIMARY KEY,
                    user_id BIGINT NOT NULL,
                    expires_at BIGINT NOT NULL
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS friend_requests (
                    id {id_type},
                    sender_id BIGINT NOT NULL,
                    receiver_id BIGINT NOT NULL,
                    status VARCHAR(16) NOT NULL DEFAULT 'pending',
                    created_at {timestamp_type} NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (sender_id, receiver_id)
                )
                """.format(id_type=id_type, timestamp_type=timestamp_type)
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS friendships (
                    user_a BIGINT NOT NULL,
                    user_b BIGINT NOT NULL,
                    created_at {timestamp_type} NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (user_a, user_b)
                )
                """.format(timestamp_type=timestamp_type)
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS conversations (
                    id {id_type},
                    type VARCHAR(16) NOT NULL,
                    name VARCHAR(80),
                    created_by BIGINT NOT NULL,
                    dm_pair VARCHAR(48) UNIQUE,
                    key_context VARCHAR(80) NOT NULL,
                    created_at {timestamp_type} NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """.format(id_type=id_type, timestamp_type=timestamp_type)
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS conversation_members (
                    conversation_id BIGINT NOT NULL,
                    user_id BIGINT NOT NULL,
                    PRIMARY KEY (conversation_id, user_id)
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS conversation_keys (
                    conversation_id BIGINT NOT NULL,
                    user_id BIGINT NOT NULL,
                    sender_id BIGINT NOT NULL,
                    iv VARCHAR(32) NOT NULL,
                    ciphertext TEXT NOT NULL,
                    PRIMARY KEY (conversation_id, user_id)
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS conversation_messages (
                    id {id_type},
                    conversation_id BIGINT NOT NULL,
                    sender_id BIGINT NOT NULL,
                    iv VARCHAR(32) NOT NULL,
                    ciphertext TEXT NOT NULL,
                    created_at {timestamp_type} NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """.format(id_type=id_type, timestamp_type=timestamp_type)
            )
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS conversation_messages_chat_id_idx "
                "ON conversation_messages (conversation_id, id)"
            )

    def create_user(
        self, username, email, password_salt, password_hash, public_key,
        private_key_ciphertext, private_key_iv, private_key_salt,
        email_verified=False, google_sub=None,
    ):
        sql = (
            "INSERT INTO app_users (username, username_norm, email, password_salt, "
            "password_hash, public_key, private_key_ciphertext, private_key_iv, "
            "private_key_salt, email_verified, google_sub) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
        )
        values = (
            username,
            username.lower(),
            email.lower() if email else None,
            password_salt,
            password_hash,
            json.dumps(
                {key: public_key[key] for key in ("kty", "crv", "x", "y")},
                separators=(",", ":"),
            ),
            private_key_ciphertext,
            private_key_iv,
            private_key_salt,
            email_verified,
            google_sub,
        )
        with self._connection() as connection:
            cursor = connection.cursor()
            if self.is_postgres:
                cursor.execute(sql + " RETURNING id", values)
                return cursor.fetchone()[0]
            cursor.execute(self._query(sql), values)
            return cursor.lastrowid

    def get_user_by_login(self, login):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT id, username, email, password_salt, password_hash, "
                    "public_key, private_key_ciphertext, private_key_iv, "
                    "private_key_salt, ai_name, email_verified, google_sub FROM app_users "
                    "WHERE username_norm = %s OR LOWER(email) = %s LIMIT 1"
                ),
                (login.lower(), login.lower()),
            )
            row = cursor.fetchone()
        return self._user_row(row) if row else None

    def get_user(self, user_id):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT id, username, email, password_salt, password_hash, "
                    "public_key, private_key_ciphertext, private_key_iv, "
                    "private_key_salt, ai_name, email_verified, google_sub "
                    "FROM app_users WHERE id = %s"
                ),
                (user_id,),
            )
            row = cursor.fetchone()
        return self._user_row(row) if row else None

    @staticmethod
    def _user_row(row):
        return {
            "id": row[0],
            "username": row[1],
            "email": row[2],
            "passwordSalt": row[3],
            "passwordHash": row[4],
            "publicKey": json.loads(row[5]),
            "privateKeyCiphertext": row[6],
            "privateKeyIv": row[7],
            "privateKeySalt": row[8],
            "aiName": row[9],
            "emailVerified": bool(row[10]),
            "googleSub": row[11],
        }

    def get_user_by_google_sub(self, google_sub):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT id, username, email, password_salt, password_hash, "
                    "public_key, private_key_ciphertext, private_key_iv, "
                    "private_key_salt, ai_name, email_verified, google_sub "
                    "FROM app_users WHERE google_sub = %s"
                ),
                (google_sub,),
            )
            row = cursor.fetchone()
        return self._user_row(row) if row else None

    def link_google_account(self, user_id, google_sub):
        with self._connection() as connection:
            connection.cursor().execute(
                self._query(
                    "UPDATE app_users SET google_sub = %s, email_verified = TRUE "
                    "WHERE id = %s"
                ),
                (google_sub, user_id),
            )

    def create_email_token(self, table_name, token_hash, user_id, expires_at):
        if table_name not in ("email_verification_tokens", "password_reset_tokens"):
            raise ValueError("Invalid token type.")
        with self._connection() as connection:
            connection.cursor().execute(
                self._query(
                    f"INSERT INTO {table_name} (token_hash, user_id, expires_at) "
                    "VALUES (%s, %s, %s)"
                ),
                (token_hash, user_id, expires_at),
            )

    def consume_email_token(self, table_name, token_hash):
        if table_name not in ("email_verification_tokens", "password_reset_tokens"):
            raise ValueError("Invalid token type.")
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    f"SELECT user_id FROM {table_name} "
                    "WHERE token_hash = %s AND expires_at > %s"
                ),
                (token_hash, int(time.time())),
            )
            row = cursor.fetchone()
            if not row:
                return None
            cursor.execute(
                self._query(f"DELETE FROM {table_name} WHERE token_hash = %s"),
                (token_hash,),
            )
            return row[0]

    def verify_email(self, user_id):
        with self._connection() as connection:
            connection.cursor().execute(
                self._query("UPDATE app_users SET email_verified = TRUE WHERE id = %s"),
                (user_id,),
            )

    def update_password(self, user_id, salt, password_hash):
        with self._connection() as connection:
            connection.cursor().execute(
                self._query(
                    "UPDATE app_users SET password_salt = %s, password_hash = %s "
                    "WHERE id = %s"
                ),
                (salt, password_hash, user_id),
            )

    def delete_user_sessions(self, user_id):
        with self._connection() as connection:
            connection.cursor().execute(
                self._query("DELETE FROM app_sessions WHERE user_id = %s"),
                (user_id,),
            )

    def create_session(self, token_hash, user_id, expires_at):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "INSERT INTO app_sessions (token_hash, user_id, expires_at) "
                    "VALUES (%s, %s, %s)"
                ),
                (token_hash, user_id, expires_at),
            )

    def get_session_user(self, token_hash):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT user_id FROM app_sessions WHERE token_hash = %s "
                    "AND expires_at > %s"
                ),
                (token_hash, int(time.time())),
            )
            row = cursor.fetchone()
        return self.get_user(row[0]) if row else None

    def delete_session(self, token_hash):
        with self._connection() as connection:
            connection.cursor().execute(
                self._query("DELETE FROM app_sessions WHERE token_hash = %s"),
                (token_hash,),
            )

    def search_users(self, query, exclude_user_id):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT id, username, public_key FROM app_users "
                    "WHERE username_norm LIKE %s AND id != %s "
                    "ORDER BY username_norm LIMIT 20"
                ),
                (f"%{query.lower()}%", exclude_user_id),
            )
            return [
                {"id": row[0], "username": row[1], "publicKey": json.loads(row[2])}
                for row in cursor.fetchall()
            ]

    def send_friend_request(self, sender_id, receiver_id):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query("SELECT 1 FROM app_users WHERE id = %s"),
                (receiver_id,),
            )
            if not cursor.fetchone():
                raise ValueError("User was not found.")
            cursor.execute(
                self._query(
                    "SELECT 1 FROM friendships WHERE user_a = %s AND user_b = %s"
                ),
                (min(sender_id, receiver_id), max(sender_id, receiver_id)),
            )
            if cursor.fetchone():
                return "friends"
            cursor.execute(
                self._query(
                    "SELECT id, status FROM friend_requests "
                    "WHERE sender_id = %s AND receiver_id = %s"
                ),
                (sender_id, receiver_id),
            )
            existing = cursor.fetchone()
            if existing:
                return existing[1]
            cursor.execute(
                self._query(
                    "SELECT id FROM friend_requests WHERE sender_id = %s "
                    "AND receiver_id = %s AND status = 'pending'"
                ),
                (receiver_id, sender_id),
            )
            incoming = cursor.fetchone()
            if incoming:
                accepted = self._accept_friend_request(connection, incoming[0], receiver_id)
                return "friends" if accepted else "pending"
            cursor.execute(
                self._query(
                    "INSERT INTO friend_requests (sender_id, receiver_id) "
                    "VALUES (%s, %s)"
                ),
                (sender_id, receiver_id),
            )
            return "pending"

    def _accept_friend_request(self, connection, request_id, accepting_user_id):
        cursor = connection.cursor()
        cursor.execute(
            self._query(
                "SELECT sender_id, receiver_id FROM friend_requests "
                "WHERE id = %s AND receiver_id = %s AND status = 'pending'"
            ),
            (request_id, accepting_user_id),
        )
        request = cursor.fetchone()
        if not request:
            return False
        cursor.execute(
            self._query("UPDATE friend_requests SET status = 'accepted' WHERE id = %s"),
            (request_id,),
        )
        cursor.execute(
            self._query(
                "INSERT INTO friendships (user_a, user_b) VALUES (%s, %s)"
            ),
            (min(request[0], request[1]), max(request[0], request[1])),
        )
        return True

    def accept_friend_request(self, request_id, user_id):
        with self._connection() as connection:
            return self._accept_friend_request(connection, request_id, user_id)

    def get_friends(self, user_id):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT u.id, u.username, u.public_key FROM friendships f "
                    "JOIN app_users u ON u.id = CASE WHEN f.user_a = %s "
                    "THEN f.user_b ELSE f.user_a END "
                    "WHERE f.user_a = %s OR f.user_b = %s ORDER BY u.username"
                ),
                (user_id, user_id, user_id),
            )
            return [
                {"id": row[0], "username": row[1], "publicKey": json.loads(row[2])}
                for row in cursor.fetchall()
            ]

    def get_friend_requests(self, user_id):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT r.id, u.id, u.username FROM friend_requests r "
                    "JOIN app_users u ON u.id = r.sender_id "
                    "WHERE r.receiver_id = %s AND r.status = 'pending' "
                    "ORDER BY r.id DESC"
                ),
                (user_id,),
            )
            return [
                {"id": row[0], "userId": row[1], "username": row[2]}
                for row in cursor.fetchall()
            ]

    def _are_friends(self, cursor, user_a, user_b):
        cursor.execute(
            self._query(
                "SELECT 1 FROM friendships WHERE user_a = %s AND user_b = %s"
            ),
            (min(user_a, user_b), max(user_a, user_b)),
        )
        return cursor.fetchone() is not None

    def create_direct_chat(self, user_id, friend_id, key_envelopes, key_context):
        pair = f"{min(user_id, friend_id)}:{max(user_id, friend_id)}"
        with self._connection() as connection:
            cursor = connection.cursor()
            if not self._are_friends(cursor, user_id, friend_id):
                raise ValueError("You can only chat with accepted friends.")
            cursor.execute(
                self._query(
                    "SELECT id FROM conversations WHERE type = 'direct' AND dm_pair = %s"
                ),
                (pair,),
            )
            row = cursor.fetchone()
            if row:
                return row[0]
            if set(key_envelopes) != {str(user_id), str(friend_id)}:
                raise ValueError("Encrypted keys must be supplied for both chat members.")
            chat_id = self._insert_conversation(
                cursor, "direct", None, user_id, pair, key_context,
            )
            self._insert_members(cursor, chat_id, [user_id, friend_id])
            self._replace_chat_keys(cursor, chat_id, user_id, key_envelopes)
            return chat_id

    def create_group_chat(self, user_id, name, member_ids, key_envelopes, key_context):
        member_ids = sorted(set([user_id] + member_ids))
        if len(member_ids) > MAX_GROUP_MEMBERS:
            raise ValueError("Groups can have at most 100 members.")
        if len(member_ids) < 3:
            raise ValueError("A group needs at least 3 members, including you.")
        if set(key_envelopes) != {str(member_id) for member_id in member_ids}:
            raise ValueError("Encrypted keys must be supplied for every group member.")
        with self._connection() as connection:
            cursor = connection.cursor()
            for member_id in member_ids:
                if member_id != user_id and not self._are_friends(cursor, user_id, member_id):
                    raise ValueError("Group members must be your accepted friends.")
            chat_id = self._insert_conversation(
                cursor, "group", name, user_id, None, key_context,
            )
            self._insert_members(cursor, chat_id, member_ids)
            self._replace_chat_keys(cursor, chat_id, user_id, key_envelopes)
            return chat_id

    def create_ai_chat(self, user_id, key_envelope, key_context):
        pair = f"ai:{user_id}"
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query("SELECT id FROM conversations WHERE type = 'ai' AND dm_pair = %s"),
                (pair,),
            )
            existing = cursor.fetchone()
            if existing:
                return existing[0]
            chat_id = self._insert_conversation(
                cursor, "ai", "Your AI", user_id, pair, key_context,
            )
            self._insert_members(cursor, chat_id, [user_id])
            self._replace_chat_keys(cursor, chat_id, user_id, {str(user_id): key_envelope})
            return chat_id

    def _insert_conversation(self, cursor, chat_type, name, user_id, dm_pair, key_context):
        sql = (
            "INSERT INTO conversations (type, name, created_by, dm_pair, key_context) "
            "VALUES (%s, %s, %s, %s, %s)"
        )
        values = (chat_type, name, user_id, dm_pair, key_context)
        if self.is_postgres:
            cursor.execute(sql + " RETURNING id", values)
            return cursor.fetchone()[0]
        cursor.execute(self._query(sql), values)
        return cursor.lastrowid

    def _insert_members(self, cursor, chat_id, member_ids):
        for member_id in member_ids:
            cursor.execute(
                self._query(
                    "INSERT INTO conversation_members (conversation_id, user_id) "
                    "VALUES (%s, %s)"
                ),
                (chat_id, member_id),
            )

    def _replace_chat_keys(self, cursor, chat_id, sender_id, key_envelopes):
        for user_id, envelope in key_envelopes.items():
            cursor.execute(
                self._query(
                    "INSERT INTO conversation_keys "
                    "(conversation_id, user_id, sender_id, iv, ciphertext) "
                    "VALUES (%s, %s, %s, %s, %s)"
                ),
                (chat_id, int(user_id), sender_id, envelope["iv"], envelope["ciphertext"]),
            )

    def list_chats(self, user_id):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT c.id, c.type, c.name, c.key_context, "
                    "k.sender_id, k.iv, k.ciphertext, "
                    "u.username, u.public_key, "
                    "(SELECT MAX(m.id) FROM conversation_messages m "
                    "WHERE m.conversation_id = c.id), "
                    "(SELECT other_user.username FROM conversation_members other_member "
                    "JOIN app_users other_user ON other_user.id = other_member.user_id "
                    "WHERE other_member.conversation_id = c.id "
                    "AND other_member.user_id != %s LIMIT 1) "
                    "FROM conversations c "
                    "JOIN conversation_members mine ON mine.conversation_id = c.id "
                    "AND mine.user_id = %s "
                    "LEFT JOIN conversation_keys k ON k.conversation_id = c.id "
                    "AND k.user_id = %s "
                    "LEFT JOIN app_users u ON u.id = k.sender_id "
                    "ORDER BY c.id DESC"
                ),
                (user_id, user_id, user_id),
            )
            rows = cursor.fetchall()
        result = []
        for row in rows:
            chat = {
                "id": row[0],
                "type": row[1],
                "name": row[2],
                "keyContext": row[3],
                "lastMessageId": row[9] or 0,
                "otherUsername": row[10],
            }
            if row[4] is not None:
                chat["keyEnvelope"] = {
                    "senderId": row[4],
                    "senderPublicKey": json.loads(row[8]),
                    "iv": row[5],
                    "ciphertext": row[6],
                }
                chat["keySender"] = row[7]
            result.append(chat)
        return result

    def get_chat_members(self, user_id, chat_id):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT u.id, u.username, u.public_key FROM conversation_members m "
                    "JOIN app_users u ON u.id = m.user_id "
                    "WHERE m.conversation_id = %s AND EXISTS ("
                    "SELECT 1 FROM conversation_members mine "
                    "WHERE mine.conversation_id = m.conversation_id AND mine.user_id = %s)"
                ),
                (chat_id, user_id),
            )
            rows = cursor.fetchall()
        return [
            {"id": row[0], "username": row[1], "publicKey": json.loads(row[2])}
            for row in rows
        ]

    def get_chat_messages(self, user_id, chat_id, after, limit=POLL_BATCH_SIZE):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT u.username FROM conversation_members m "
                    "JOIN app_users u ON u.id = m.user_id "
                    "WHERE m.conversation_id = %s AND m.user_id = %s"
                ),
                (chat_id, user_id),
            )
            if not cursor.fetchone():
                raise PermissionError("You are not a member of this conversation.")
            cursor.execute(
                self._query(
                    "SELECT id, sender_id, iv, ciphertext FROM conversation_messages "
                    "WHERE conversation_id = %s AND id > %s "
                    "ORDER BY id ASC LIMIT %s"
                ),
                (chat_id, after, limit),
            )
            rows = cursor.fetchall()
            return [
                {
                    "id": row[0],
                    "senderId": row[1],
                    "iv": row[2],
                    "ciphertext": row[3],
                }
                for row in rows
            ]

    def add_chat_message(self, user_id, chat_id, envelope):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT 1 FROM conversation_members "
                    "WHERE conversation_id = %s AND user_id = %s"
                ),
                (chat_id, user_id),
            )
            if not cursor.fetchone():
                raise PermissionError("You are not a member of this conversation.")
            sql = (
                "INSERT INTO conversation_messages "
                "(conversation_id, sender_id, iv, ciphertext) VALUES (%s, %s, %s, %s)"
            )
            values = (chat_id, user_id, envelope["iv"], envelope["ciphertext"])
            if self.is_postgres:
                cursor.execute(sql + " RETURNING id", values)
                return cursor.fetchone()[0]
            cursor.execute(self._query(sql), values)
            return cursor.lastrowid

    def update_ai_name(self, user_id, name):
        with self._connection() as connection:
            connection.cursor().execute(
                self._query("UPDATE app_users SET ai_name = %s WHERE id = %s"),
                (name, user_id),
            )

    def add_message(self, room_name, envelope):
        with self._connection() as connection:
            cursor = connection.cursor()
            sql = (
                "INSERT INTO chat_messages (room_name, iv, ciphertext) "
                "VALUES (%s, %s, %s)"
            )
            if self.is_postgres:
                cursor.execute(sql + " RETURNING id", (
                    room_name,
                    envelope["iv"],
                    envelope["ciphertext"],
                ))
                return cursor.fetchone()[0]
            cursor.execute(self._query(sql), (
                room_name,
                envelope["iv"],
                envelope["ciphertext"],
            ))
            return cursor.lastrowid

    def get_messages(self, room_name, after, limit=POLL_BATCH_SIZE):
        with self._connection() as connection:
            cursor = connection.cursor()
            cursor.execute(
                self._query(
                    "SELECT id, iv, ciphertext FROM chat_messages "
                    "WHERE room_name = %s AND id > %s ORDER BY id ASC LIMIT %s"
                ),
                (room_name, after, limit),
            )
            return [
                {
                    "sequence": row[0],
                    "envelope": {
                        "type": "message",
                        "iv": row[1],
                        "ciphertext": row[2],
                    },
                }
                for row in cursor.fetchall()
            ]


message_store = MessageStore(DATABASE_URL)


rooms = {}
rooms_lock = threading.Lock()
account_ai_requests = {}
account_ai_lock = threading.Lock()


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


def is_valid_public_key(public_key):
    if not isinstance(public_key, dict):
        return False
    if "d" in public_key:
        return False
    if public_key.get("kty") != "EC" or public_key.get("crv") != "P-256":
        return False
    return all(
        isinstance(public_key.get(field), str)
        and re.fullmatch(r"[A-Za-z0-9_-]{43}", public_key[field]) is not None
        for field in ("x", "y")
    )


def is_valid_key_envelope(envelope):
    if not isinstance(envelope, dict):
        return False
    iv = envelope.get("iv")
    ciphertext = envelope.get("ciphertext")
    if not isinstance(iv, str) or re.fullmatch(r"[A-Za-z0-9+/]{16}", iv) is None:
        return False
    if not isinstance(ciphertext, str) or not 24 <= len(ciphertext) <= 4096:
        return False
    if CHAT_ENVELOPE_PATTERN.fullmatch(ciphertext) is None:
        return False
    try:
        return len(base64.b64decode(iv, validate=True)) == 12 and len(
            base64.b64decode(ciphertext, validate=True)
        ) >= 16
    except (ValueError, binascii.Error):
        return False


def is_valid_private_key_envelope(envelope):
    if not is_valid_key_envelope(envelope):
        return False
    salt = envelope.get("salt")
    if not isinstance(salt, str) or re.fullmatch(r"[A-Za-z0-9+/]{22}==", salt) is None:
        return False
    try:
        return len(base64.b64decode(salt, validate=True)) == 16
    except (ValueError, binascii.Error):
        return False


def hash_password(password, salt=None):
    salt_bytes = secrets.token_bytes(16) if salt is None else bytes.fromhex(salt)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_bytes,
        600_000,
        dklen=64,
    )
    return salt_bytes.hex(), password_hash.hex()


def verify_password(password, salt, expected_hash):
    try:
        _, actual_hash = hash_password(password, salt)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual_hash, expected_hash)


def email_service_configured():
    return bool(os.environ.get("SMTP_HOST") and os.environ.get("SMTP_FROM"))


def send_account_email(recipient, subject, body):
    host = os.environ.get("SMTP_HOST", "").strip()
    sender = os.environ.get("SMTP_FROM", "").strip()
    if not host or not sender:
        raise AuthenticationServiceError(
            "Email verification is not configured. Set SMTP_HOST and SMTP_FROM."
        )
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)
    try:
        port = int(os.environ.get("SMTP_PORT", "465"))
    except ValueError as error:
        raise AuthenticationServiceError("SMTP_PORT must be a valid TCP port.") from error
    if not 1 <= port <= 65535:
        raise AuthenticationServiceError("SMTP_PORT must be between 1 and 65535.")
    username = os.environ.get("SMTP_USERNAME", "")
    password = os.environ.get("SMTP_PASSWORD", "")
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=15) as smtp:
                if username:
                    smtp.login(username, password)
                smtp.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=15) as smtp:
                smtp.starttls()
                if username:
                    smtp.login(username, password)
                smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        logger.warning("Could not send account email: %s", error)
        raise AuthenticationServiceError(
            "Could not send account email. Check SMTP settings and try again."
        ) from error


def verify_google_identity(id_token):
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    if not client_id:
        raise AuthenticationServiceError("Google sign-in is not configured.")
    if not isinstance(id_token, str) or not id_token or len(id_token) > 8192:
        raise AuthenticationServiceError("Invalid Google sign-in token.")
    request = URLRequest(
        "https://oauth2.googleapis.com/tokeninfo?" + urlencode({"id_token": id_token}),
        method="GET",
    )
    try:
        with urlopen(request, timeout=10) as response:
            identity = json.loads(response.read())
    except HTTPError as error:
        logger.info("Google token verification returned HTTP %s", error.code)
        raise AuthenticationServiceError("Google sign-in could not be verified.") from error
    except (URLError, TimeoutError) as error:
        logger.warning("Could not reach Google token verification: %s", error)
        raise AuthenticationServiceError("Google sign-in is temporarily unavailable.") from error
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise AuthenticationServiceError("Google returned an invalid sign-in response.") from error
    if (
        not isinstance(identity, dict)
        or identity.get("aud") != client_id
        or identity.get("iss") not in ("accounts.google.com", "https://accounts.google.com")
        or identity.get("email_verified") != "true"
        or not identity.get("email")
        or not identity.get("sub")
    ):
        raise AuthenticationServiceError("Google account identity or email is not verified.")
    try:
        if int(identity.get("exp", "0")) <= int(time.time()):
            raise AuthenticationServiceError("Google sign-in token has expired.")
    except (TypeError, ValueError) as error:
        raise AuthenticationServiceError("Google returned an invalid token expiry.") from error
    return {
        "sub": identity["sub"],
        "email": identity["email"].lower(),
    }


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
            room.ai_requests[client_id] = deque()
            return client_id, 0, len(room.clients)


def leave_room(room_name, client_id):
    with rooms_lock:
        room = rooms.get(room_name)
        if room is None:
            return 0
        with room.condition:
            room.clients.pop(client_id, None)
            room.ai_requests.pop(client_id, None)
            count = len(room.clients)
            room.condition.notify_all()
        if count == 0:
            rooms.pop(room_name, None)
        return count


class ChatRequestHandler(BaseHTTPRequestHandler):
    server_version = "ChadChat"
    sys_version = ""

    def log_message(self, _format, *_args):
        return

    def _send_bytes(self, status, content_type, body, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self' https://accounts.google.com "
            "https://oauth2.googleapis.com http://localhost:* http://127.0.0.1:*; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' https://accounts.google.com/gsi/client; "
            "frame-src https://accounts.google.com; img-src 'self' data:; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            body,
            extra_headers,
        )

    def _session_token_hash(self):
        cookie_header = self.headers.get("Cookie", "")
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except CookieError:
            return None
        morsel = cookie.get("cipherchat_session")
        if morsel is None:
            return None
        return hashlib.sha256(morsel.value.encode("utf-8")).hexdigest()

    def _current_user(self):
        token_hash = self._session_token_hash()
        if not token_hash:
            return None
        return message_store.get_session_user(token_hash)

    def _require_user(self):
        try:
            user = self._current_user()
        except DatabaseError:
            logger.exception("Could not read account session")
            self._send_json(503, {"error": "Account service is temporarily unavailable."})
            return None
        if user is None:
            self._send_json(401, {"error": "Please sign in to continue."})
            return None
        return user

    @staticmethod
    def _session_cookie(token, secure, max_age=SESSION_LIFETIME_SECONDS):
        value = f"cipherchat_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
        if secure:
            value += "; Secure"
        return value

    def _user_payload(self, user):
        return {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "publicKey": user["publicKey"],
            "emailVerified": user["emailVerified"],
            "privateKeyEnvelope": {
                "ciphertext": user["privateKeyCiphertext"],
                "iv": user["privateKeyIv"],
                "salt": user["privateKeySalt"],
            },
            "aiName": user["aiName"],
        }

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
        if parsed.path.startswith("/api/"):
            self._account_get(parsed.path, parse_qs(parsed.query))
            return
        if parsed.path == "/healthz":
            self._send_bytes(200, "text/plain; charset=utf-8", b"ok\n")
            return

        asset_name = {
            "/": "index.html",
            "/index.html": "index.html",
            "/styles.css": "styles.css",
            "/client.js": "client.js",
            "/brand-mark.svg": "brand-mark.svg",
        }.get(parsed.path)
        if asset_name is None:
            self._send_json(404, {"error": "Not found"})
            return

        content_types = {
            "index.html": "text/html; charset=utf-8",
            "styles.css": "text/css; charset=utf-8",
            "client.js": "text/javascript; charset=utf-8",
            "brand-mark.svg": "image/svg+xml",
        }
        try:
            body = (PUBLIC_DIRECTORY / asset_name).read_bytes()
        except OSError:
            self._send_json(500, {"error": "Unable to load the application"})
            return
        self._send_bytes(200, content_types[asset_name], body)

    def do_POST(self):
        parsed = urlsplit(self.path)
        account_routes = {
            "/api/register",
            "/api/login",
            "/api/auth/google",
            "/api/logout",
            "/api/email/verify",
            "/api/email/resend",
            "/api/password-reset/request",
            "/api/password-reset/confirm",
            "/api/friends/request",
            "/api/friends/accept",
            "/api/chats/direct",
            "/api/chats/group",
            "/api/chats/ai",
            "/api/chats/message",
            "/api/ai/name",
            "/api/ai/personal",
        }
        if parsed.path not in account_routes:
            self._send_json(404, {"error": "Not found"})
            return
        if not same_origin(self):
            self._send_json(403, {"error": "Request origin is not allowed"})
            return

        payload = self._read_json()
        if payload is None:
            self._send_json(400, {"error": "Invalid request body"})
            return
        if parsed.path in account_routes:
            self._account_post(parsed.path, payload)
            return

    def _account_get(self, path, query):
        if path == "/api/auth/providers":
            self._send_json(200, {
                "googleClientId": os.environ.get("GOOGLE_CLIENT_ID", ""),
                "emailVerificationConfigured": email_service_configured(),
            })
            return
        if path == "/api/session":
            try:
                user = self._current_user()
            except DatabaseError:
                logger.exception("Could not read current account")
                self._send_json(503, {"error": "Account service is temporarily unavailable."})
                return
            if user is None:
                self._send_json(200, {"user": None})
                return
            self._send_json(200, {"user": self._user_payload(user)})
            return

        user = self._require_user()
        if user is None:
            return
        try:
            if path == "/api/users/search":
                term = query.get("q", [""])[0].strip()
                if len(term) < 2 or len(term) > 32:
                    self._send_json(200, {"users": []})
                    return
                self._send_json(200, {
                    "users": message_store.search_users(term, user["id"]),
                })
            elif path == "/api/friends":
                self._send_json(200, {
                    "friends": message_store.get_friends(user["id"]),
                })
            elif path == "/api/friend-requests":
                self._send_json(200, {
                    "requests": message_store.get_friend_requests(user["id"]),
                })
            elif path == "/api/chats":
                self._send_json(200, {
                    "chats": message_store.list_chats(user["id"]),
                })
            elif path == "/api/chats/messages":
                chat_id = self._positive_int(query.get("chatId", [None])[0])
                after = self._nonnegative_int(query.get("after", ["0"])[0])
                if chat_id is None or after is None:
                    self._send_json(400, {"error": "Invalid conversation or message cursor."})
                    return
                messages = message_store.get_chat_messages(user["id"], chat_id, after)
                self._send_json(200, {"messages": messages})
            elif path == "/api/chats/members":
                chat_id = self._positive_int(query.get("chatId", [None])[0])
                if chat_id is None:
                    self._send_json(400, {"error": "Invalid conversation."})
                    return
                self._send_json(200, {
                    "members": message_store.get_chat_members(user["id"], chat_id),
                })
            else:
                self._send_json(404, {"error": "Not found"})
        except PermissionError as error:
            self._send_json(403, {"error": str(error)})
        except AuthenticationServiceError as error:
            self._send_json(503, {"error": str(error)})
        except DatabaseError:
            logger.exception("Could not load account data")
            self._send_json(503, {"error": "Account data is temporarily unavailable."})

    def _account_post(self, path, payload):
        try:
            if path == "/api/email/verify":
                self._verify_email(payload)
                return
            if path == "/api/email/resend":
                self._resend_verification(payload)
                return
            if path == "/api/password-reset/request":
                self._request_password_reset(payload)
                return
            if path == "/api/password-reset/confirm":
                self._complete_password_reset(payload)
                return
            if path == "/api/register":
                self._register(payload)
                return
            if path == "/api/login":
                self._login(payload)
                return
            if path == "/api/auth/google":
                self._google_login(payload)
                return
            if path == "/api/logout":
                token_hash = self._session_token_hash()
                if token_hash:
                    message_store.delete_session(token_hash)
                self._send_json(200, {"ok": True}, [
                    ("Set-Cookie", self._session_cookie("", self._is_secure_request(), 0)),
                ])
                return

            user = self._require_user()
            if user is None:
                return
            if path == "/api/friends/request":
                friend_id = self._positive_int(payload.get("userId"))
                if friend_id is None or friend_id == user["id"]:
                    self._send_json(400, {"error": "Choose a valid user to add."})
                    return
                status = message_store.send_friend_request(user["id"], friend_id)
                self._send_json(200, {"status": status})
            elif path == "/api/friends/accept":
                request_id = self._positive_int(payload.get("requestId"))
                if request_id is None:
                    self._send_json(400, {"error": "Invalid friend request."})
                    return
                accepted = message_store.accept_friend_request(request_id, user["id"])
                if not accepted:
                    self._send_json(404, {"error": "Friend request was not found."})
                    return
                self._send_json(200, {"ok": True})
            elif path == "/api/chats/direct":
                friend_id = self._positive_int(payload.get("friendId"))
                envelopes = self._validated_key_envelopes(payload.get("keyEnvelopes"))
                key_context = payload.get("keyContext")
                if friend_id is None or envelopes is None or not self._valid_key_context(key_context):
                    self._send_json(400, {"error": "Invalid direct chat key envelopes."})
                    return
                chat_id = message_store.create_direct_chat(
                    user["id"], friend_id, envelopes, key_context,
                )
                self._send_json(200, {"chatId": chat_id})
            elif path == "/api/chats/group":
                chat_id = self._create_group_chat(user["id"], payload)
                if chat_id is not None:
                    self._send_json(200, {"chatId": chat_id})
            elif path == "/api/chats/ai":
                key_context = payload.get("keyContext")
                envelope = payload.get("keyEnvelope")
                if not self._valid_key_context(key_context) or not is_valid_key_envelope(envelope):
                    self._send_json(400, {"error": "Invalid personal AI chat key envelope."})
                    return
                chat_id = message_store.create_ai_chat(user["id"], envelope, key_context)
                self._send_json(200, {"chatId": chat_id})
            elif path == "/api/chats/message":
                chat_id = self._positive_int(payload.get("chatId"))
                envelope = {
                    "type": "message",
                    "iv": payload.get("iv"),
                    "ciphertext": payload.get("ciphertext"),
                }
                if chat_id is None or not is_valid_envelope(envelope):
                    self._send_json(400, {"error": "Invalid encrypted message."})
                    return
                message_id = message_store.add_chat_message(user["id"], chat_id, envelope)
                self._send_json(200, {"messageId": message_id})
            elif path == "/api/ai/name":
                name = payload.get("name")
                if not isinstance(name, str) or not name.strip() or len(name.strip()) > 32:
                    self._send_json(400, {"error": "Your AI name must be 1–32 characters."})
                    return
                message_store.update_ai_name(user["id"], name.strip())
                self._send_json(200, {"aiName": name.strip()})
            elif path == "/api/ai/personal":
                self._personal_ai(user, payload)
            else:
                self._send_json(404, {"error": "Not found"})
        except ValueError as error:
            self._send_json(400, {"error": str(error)})
        except PermissionError as error:
            self._send_json(403, {"error": str(error)})
        except AuthenticationServiceError as error:
            self._send_json(503, {"error": str(error)})
        except DatabaseError:
            logger.exception("Could not process account request")
            self._send_json(503, {"error": "Account service is temporarily unavailable."})

    @staticmethod
    def _positive_int(value):
        try:
            result = int(value)
        except (ValueError, TypeError):
            return None
        return result if result > 0 else None

    @staticmethod
    def _nonnegative_int(value):
        try:
            result = int(value)
        except (ValueError, TypeError):
            return None
        return result if result >= 0 else None

    def _validated_key_envelopes(self, envelopes):
        if not isinstance(envelopes, dict) or not 1 <= len(envelopes) <= MAX_GROUP_MEMBERS:
            return None
        if any(not key.isdigit() or not is_valid_key_envelope(value) for key, value in envelopes.items()):
            return None
        return envelopes

    def _create_group_chat(self, user_id, payload):
        name = payload.get("name")
        raw_ids = payload.get("memberIds")
        envelopes = self._validated_key_envelopes(payload.get("keyEnvelopes"))
        key_context = payload.get("keyContext")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
            self._send_json(400, {"error": "Group name must be 1–80 characters."})
            return None
        if not isinstance(raw_ids, list) or not 2 <= len(raw_ids) < MAX_GROUP_MEMBERS:
            self._send_json(400, {"error": "Choose 2–99 friends; groups are limited to 100 members."})
            return None
        member_ids = [self._positive_int(value) for value in raw_ids]
        if any(value is None for value in member_ids) or len(set(member_ids)) != len(member_ids):
            self._send_json(400, {"error": "Group members must be unique valid users."})
            return None
        if envelopes is None or not self._valid_key_context(key_context):
            self._send_json(400, {"error": "Invalid group key envelopes."})
            return None
        return message_store.create_group_chat(
            user_id,
            name.strip(),
            member_ids,
            envelopes,
            key_context,
        )

    @staticmethod
    def _valid_key_context(context):
        return (
            isinstance(context, str)
            and 20 <= len(context) <= 80
            and re.fullmatch(r"[A-Za-z0-9_-]+", context) is not None
        )

    def _register(self, payload):
        username = payload.get("username")
        password = payload.get("password")
        email = payload.get("email")
        public_key = payload.get("publicKey")
        private_envelope = payload.get("privateKeyEnvelope")
        if not isinstance(username, str) or not USERNAME_PATTERN.fullmatch(username):
            self._send_json(400, {"error": "Username must be 3–32 letters, numbers, or underscores."})
            return
        if not isinstance(password, str) or not 12 <= len(password) <= 1024:
            self._send_json(400, {"error": "Account password must be at least 12 characters."})
            return
        if email is not None:
            if not isinstance(email, str):
                self._send_json(400, {"error": "Enter a valid email address."})
                return
            email = email.strip().lower()
            if len(email) > 254 or re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) is None:
                self._send_json(400, {"error": "Enter a valid email address."})
                return
        if not is_valid_public_key(public_key) or not is_valid_private_key_envelope(private_envelope):
            self._send_json(400, {"error": "Invalid encrypted private key or public key."})
            return
        if message_store.get_user_by_login(username):
            self._send_json(409, {
                "error": "Username already exists. Please choose another username.",
            })
            return
        if email and message_store.get_user_by_login(email):
            self._send_json(409, {
                "error": "Email already exists. Please use another email or sign in.",
            })
            return
        if email and not email_service_configured():
            self._send_json(
                503,
                {"error": "Email sign-in needs SMTP verification. Configure SMTP or register with a username only."},
            )
            return
        salt, password_hash = hash_password(password)
        try:
            user_id = message_store.create_user(
                username,
                email,
                salt,
                password_hash,
                public_key,
                private_envelope["ciphertext"],
                private_envelope["iv"],
                private_envelope["salt"],
                email_verified=email is None,
            )
        except DatabaseError:
            if message_store.get_user_by_login(username):
                self._send_json(409, {
                    "error": "Username already exists. Please choose another username.",
                })
                return
            if email and message_store.get_user_by_login(email):
                self._send_json(409, {
                    "error": "Email already exists. Please use another email or sign in.",
                })
                return
            raise
        user = message_store.get_user(user_id)
        if email:
            try:
                self._send_verification_email(user)
            except AuthenticationServiceError as error:
                self._send_json(503, {"error": str(error)})
                return
            self._send_json(202, {
                "verificationRequired": True,
                "message": "Check your email to verify the account before signing in.",
            })
            return
        self._start_session(user)

    def _login(self, payload):
        login = payload.get("login")
        password = payload.get("password")
        if (
            not isinstance(login, str) or not login.strip() or len(login) > 254
            or not isinstance(password, str) or len(password) > 1024
        ):
            self._send_json(400, {"error": "Enter your username/email and password."})
            return
        user = message_store.get_user_by_login(login.strip())
        if user is None or not verify_password(
            password,
            user["passwordSalt"],
            user["passwordHash"],
        ):
            self._send_json(401, {"error": "Username/email or password is incorrect."})
            return
        if user["email"] and not user["emailVerified"]:
            self._send_json(403, {"error": "Verify your email before signing in."})
            return
        self._start_session(user)

    def _send_verification_email(self, user):
        token = secrets.token_urlsafe(32)
        message_store.create_email_token(
            "email_verification_tokens",
            hashlib.sha256(token.encode("utf-8")).hexdigest(),
            user["id"],
            int(time.time()) + 24 * 60 * 60,
        )
        base_url = os.environ.get(
            "APP_BASE_URL",
            os.environ.get("RENDER_EXTERNAL_URL", "http://localhost:3000"),
        ).rstrip("/")
        send_account_email(
            user["email"],
            "Verify your Chad Chat email",
            f"Verify your Chad Chat account by opening {base_url}/?verify={token}\n"
            "If you did not create this account, ignore this email.",
        )

    def _verify_email(self, payload):
        token = payload.get("token")
        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            self._send_json(400, {"error": "Invalid email verification token."})
            return
        user_id = message_store.consume_email_token(
            "email_verification_tokens",
            hashlib.sha256(token.encode("utf-8")).hexdigest(),
        )
        if user_id is None:
            self._send_json(400, {"error": "This email verification link is invalid or expired."})
            return
        message_store.verify_email(user_id)
        self._send_json(200, {"ok": True})

    def _resend_verification(self, payload):
        if not email_service_configured():
            raise AuthenticationServiceError("Email verification is not configured on this server.")
        email = payload.get("email")
        if not isinstance(email, str) or len(email) > 254:
            self._send_json(400, {"error": "Enter a valid email address."})
            return
        user = message_store.get_user_by_login(email.strip())
        if user and user["email"] and not user["emailVerified"]:
            self._send_verification_email(user)
        self._send_json(200, {
            "message": "If that address has an unverified account, a verification email has been sent.",
        })

    def _request_password_reset(self, payload):
        if not email_service_configured():
            raise AuthenticationServiceError("Email password recovery is not configured on this server.")
        email = payload.get("email")
        if not isinstance(email, str) or len(email) > 254:
            self._send_json(400, {"error": "Enter a valid email address."})
            return
        user = message_store.get_user_by_login(email.strip())
        if user and user["email"] and user["emailVerified"] and email_service_configured():
            token = secrets.token_urlsafe(32)
            message_store.create_email_token(
                "password_reset_tokens",
                hashlib.sha256(token.encode("utf-8")).hexdigest(),
                user["id"],
                int(time.time()) + 60 * 60,
            )
            base_url = os.environ.get(
                "APP_BASE_URL",
                os.environ.get("RENDER_EXTERNAL_URL", "http://localhost:3000"),
            ).rstrip("/")
            send_account_email(
                user["email"],
                "Reset your Chad Chat password",
                f"Reset your Chad Chat account password at {base_url}/?reset={token}\n"
                "If you did not request this, ignore this email.",
            )
        self._send_json(200, {
            "message": "If that verified email belongs to an account, password reset instructions have been sent.",
        })

    def _complete_password_reset(self, payload):
        token = payload.get("token")
        password = payload.get("password")
        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            self._send_json(400, {"error": "Invalid password reset token."})
            return
        if not isinstance(password, str) or not 12 <= len(password) <= 1024:
            self._send_json(400, {"error": "Password must be at least 12 characters."})
            return
        user_id = message_store.consume_email_token(
            "password_reset_tokens",
            hashlib.sha256(token.encode("utf-8")).hexdigest(),
        )
        if user_id is None:
            self._send_json(400, {"error": "This password reset link is invalid or expired."})
            return
        salt, password_hash = hash_password(password)
        message_store.update_password(user_id, salt, password_hash)
        message_store.delete_user_sessions(user_id)
        self._send_json(200, {"ok": True})

    def _google_login(self, payload):
        password = payload.get("password")
        if not isinstance(password, str) or not 12 <= len(password) <= 1024:
            self._send_json(400, {"error": "Account password must be at least 12 characters."})
            return
        try:
            identity = verify_google_identity(payload.get("credential"))
        except AuthenticationServiceError as error:
            status = 503 if "not configured" in str(error) or "unavailable" in str(error) else 401
            self._send_json(status, {"error": str(error)})
            return
        user = message_store.get_user_by_google_sub(identity["sub"])
        if user is None:
            user = message_store.get_user_by_login(identity["email"])
            if user:
                if not user["emailVerified"]:
                    self._send_json(409, {
                        "error": "Verify the existing email account before linking Google sign-in.",
                    })
                    return
                message_store.link_google_account(user["id"], identity["sub"])
                user = message_store.get_user(user["id"])
            else:
                username = payload.get("username")
                public_key = payload.get("publicKey")
                private_envelope = payload.get("privateKeyEnvelope")
                if not isinstance(username, str) or not USERNAME_PATTERN.fullmatch(username):
                    self._send_json(400, {
                        "error": "Choose a 3–32 character username to create your Google account.",
                    })
                    return
                if not is_valid_public_key(public_key) or not is_valid_private_key_envelope(private_envelope):
                    self._send_json(400, {
                        "error": "Google sign-up needs a valid encrypted private key.",
                    })
                    return
                salt, password_hash = hash_password(password)
                try:
                    user_id = message_store.create_user(
                        username,
                        identity["email"],
                        salt,
                        password_hash,
                        public_key,
                        private_envelope["ciphertext"],
                        private_envelope["iv"],
                        private_envelope["salt"],
                        email_verified=True,
                        google_sub=identity["sub"],
                    )
                except DatabaseError:
                    if message_store.get_user_by_login(username):
                        self._send_json(409, {
                            "error": "Username already exists. Please choose another username.",
                        })
                        return
                    if message_store.get_user_by_login(identity["email"]):
                        self._send_json(409, {
                            "error": "Email already exists. Please use another email or sign in.",
                        })
                        return
                    raise
                user = message_store.get_user(user_id)
        self._start_session(user)

    def _start_session(self, user):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        message_store.create_session(
            token_hash,
            user["id"],
            int(time.time()) + SESSION_LIFETIME_SECONDS,
        )
        self._send_json(200, {"user": self._user_payload(user)}, [
            ("Set-Cookie", self._session_cookie(token, self._is_secure_request())),
        ])

    def _is_secure_request(self):
        return (
            os.environ.get("RENDER") == "true"
            or self.headers.get("X-Forwarded-Proto", "").lower() == "https"
        )

    def _personal_ai(self, user, payload):
        text = payload.get("text")
        consent = payload.get("consent")
        if consent is not True:
            self._send_json(400, {"error": "Explicit consent is required before sharing prompts with OpenAI."})
            return
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_AI_TEXT_LENGTH:
            self._send_json(400, {"error": "AI prompts must be 1–4000 characters."})
            return
        now = time.monotonic()
        with account_ai_lock:
            timestamps = account_ai_requests.setdefault(user["id"], deque())
            while timestamps and now - timestamps[0] >= AI_REQUEST_WINDOW_SECONDS:
                timestamps.popleft()
            if len(timestamps) >= MAX_AI_REQUESTS_PER_WINDOW:
                self._send_json(429, {"error": "AI requests are temporarily rate limited."})
                return
            timestamps.append(now)
        try:
            reply = request_openai_reply(text.strip())
        except AIServiceError as error:
            self._send_json(503, {"error": str(error)})
            return
        self._send_json(200, {"reply": reply, "aiName": user["aiName"]})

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
        while True:
            with room.condition:
                if client_id not in room.clients:
                    self._send_json(403, {"error": "Room session has expired"})
                    return
                count = len(room.clients)

            try:
                messages = message_store.get_messages(room_name, cursor)
            except DatabaseError:
                logger.exception("Could not read encrypted chat history")
                self._send_json(503, {"error": "Encrypted chat history is temporarily unavailable."})
                return

            if messages:
                self._send_json(200, {
                    "messages": messages,
                    "count": count,
                    "missed": False,
                })
                return

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._send_json(200, {"messages": [], "count": count, "missed": False})
                return

            with room.condition:
                if client_id not in room.clients:
                    self._send_json(403, {"error": "Room session has expired"})
                    return
                room.condition.wait(min(remaining, 1))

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
            try:
                message_store.add_message(room_name, envelope)
            except DatabaseError:
                logger.exception("Could not persist encrypted chat message")
                self._send_json(503, {"error": "Encrypted chat history is temporarily unavailable."})
                return
            timestamps.append(now)
            room.condition.notify_all()
        self._send_json(200, {"ok": True})

    def _request_ai(self, payload):
        room_name = payload.get("room")
        client_id = payload.get("clientId")
        text = payload.get("text")
        if not is_valid_room(room_name) or not is_valid_client(client_id):
            self._send_json(400, {"error": "Invalid room or client"})
            return
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_AI_TEXT_LENGTH:
            self._send_json(400, {"error": "AI prompts must be 1–4000 characters."})
            return

        with rooms_lock:
            room = rooms.get(room_name)
        if room is None:
            self._send_json(403, {"error": "Room session has expired"})
            return

        now = time.monotonic()
        with room.condition:
            timestamps = room.ai_requests.get(client_id)
            if timestamps is None:
                self._send_json(403, {"error": "Room session has expired"})
                return
            while timestamps and now - timestamps[0] >= AI_REQUEST_WINDOW_SECONDS:
                timestamps.popleft()
            if len(timestamps) >= MAX_AI_REQUESTS_PER_WINDOW:
                self._send_json(429, {"error": "AI requests are temporarily rate limited."})
                return
            timestamps.append(now)

        try:
            reply = request_openai_reply(text.strip())
        except AIServiceError as error:
            self._send_json(503, {"error": str(error)})
            return
        self._send_json(200, {"reply": reply})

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
    message_store.initialize()
    return ChatHTTPServer((host, port), ChatRequestHandler)


def request_openai_reply(text):
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise AIServiceError("AI is not configured. Add OPENAI_API_KEY to the server environment.")

    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini").strip()
    body = json.dumps({
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You are a helpful personal assistant. Reply concisely to the user's latest message.",
            },
            {"role": "user", "content": text},
        ],
        "max_tokens": 512,
    }).encode("utf-8")
    request = URLRequest(
        "https://api.openai.com/v1/chat/completions",
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=25) as response:
            result = json.loads(response.read())
    except HTTPError as error:
        logger.warning("OpenAI returned HTTP %s", error.code)
        raise AIServiceError(
            f"OpenAI returned HTTP {error.code}. Check the server key, model, and account limits."
        ) from error
    except (URLError, TimeoutError) as error:
        logger.warning("Could not reach OpenAI: %s", error)
        raise AIServiceError("Could not reach OpenAI. Please try again.") from error
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise AIServiceError("OpenAI returned an invalid response.") from error

    try:
        reply = result["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as error:
        raise AIServiceError("OpenAI returned an unsupported response.") from error
    if not isinstance(reply, str) or not reply.strip():
        raise AIServiceError("OpenAI returned an empty response.")
    return reply.strip()


if __name__ == "__main__":
    server = create_server()
    print(f"Chad Chat listening on http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
