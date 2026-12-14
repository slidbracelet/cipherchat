# Chad Chat

Chad Chat is a server-hosted, account-based messaging app with browser-side end-to-end encryption, friend requests, direct and group conversations, and an optional personal AI chat. The server stores ciphertext and encrypted private-key envelopes in PostgreSQL (or SQLite for local development).

## Run locally

Requires Python 3.9 or later.

```sh
python3 server.py
```

Open [http://localhost:3000](http://localhost:3000). Sign in with an existing account or select **Create an account** to register with a username and account password. The browser uses that password to encrypt each account's ECDH private key before sending it to the server. Account passwords are stored as salted PBKDF2-HMAC-SHA-256 hashes (600,000 iterations).

For local development, messages are stored in the ignored `cipherchat.db` SQLite file. Set `DATABASE_URL` to a PostgreSQL connection string to use PostgreSQL locally. Set `OPENAI_API_KEY` to enable the personal AI endpoint; optionally set `OPENAI_MODEL` (defaults to `gpt-4o-mini`).

## Deploy on Render

1. Create a PostgreSQL database in Render and set the web service's `DATABASE_URL` to its internal connection string.
2. Set `OPENAI_API_KEY` as a secret to enable personal AI. Optionally set `OPENAI_MODEL`.
3. For Google sign-in, create a Google OAuth web client ID, authorize the deployed origin, and set `GOOGLE_CLIENT_ID`.
4. For email/password sign-in, verification links, and password resets, configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and `SMTP_FROM`. Port 465 uses TLS; other ports use STARTTLS. `RENDER_EXTERNAL_URL` supplies the email link base URL; set `APP_BASE_URL` only if you need to override it.
5. Deploy. The Render Blueprint declares the database and secret settings as unsynced values.

Provider features are hidden or unavailable until their corresponding server settings are configured. Google tokens are verified against Google's token-info endpoint and the configured client ID. Email sign-in is blocked until the address is verified. Password reset changes only the account password and does not re-encrypt the private key. If the private key was protected with the previous password, encrypted chat history may become inaccessible.

## Accounts and conversations

- Usernames are 3–32 letters, numbers, or underscores. Users can find other accounts and exchange/accept friend requests.
- Direct messages require an accepted friendship. Group chats require at least three members, all already friends with the creator, and support up to 100 members.
- A new random AES-256-GCM key is created in the browser for each conversation. It is wrapped separately for every member using P-256 ECDH and HKDF. The server stores only those encrypted key envelopes and encrypted message envelopes.
- Messages are encrypted on the sender's device with AES-256-GCM before being persisted. Conversation membership is checked on every message read and write.
- Message history remains until manually deleted from the database. Existing anonymous-room endpoints are disabled.

## Personal AI and privacy

The personal AI is a separate, one-to-one conversation. Messages are stored encrypted like other conversations. A prompt is sent as plaintext to the app server and OpenAI only after the user checks consent and chooses **Ask AI**. AI prompts are not end-to-end encrypted, OpenAI usage may incur charges, and only the submitted prompt is sent (not prior chat history). Each account can rename its AI.

The server receives account passwords to authenticate sign-ins and stores only salted password hashes; the browser encrypts private keys before storage. Because the account password also unlocks the private key, a compromised server or app host could capture it. Losing the account password means losing access to encrypted history. Existing accounts created with a separate encryption passphrase may not be accessible through the new account-password flow. This app has not had an independent security audit; it does not provide forward secrecy or verified public-key fingerprints, and a compromised browser or malicious app host can access plaintext. Google, SMTP, PostgreSQL, and OpenAI services have their own availability, privacy, and capacity limits.

The server uses database-backed storage and client polling; 50 concurrent users is a design target, not a tested or guaranteed capacity. Load-test the selected Render plan and database before relying on that target.

## Tests

```sh
python3 -m unittest discover -s test -v
```
