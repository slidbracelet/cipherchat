# CipherChat

A minimal server-hosted chat app with browser-side end-to-end encryption and optional, explicitly disclosed AI assistance. The server uses only Python's standard library.

## Run locally

Requires Python 3.9 or later.

```sh
python3 server.py
```

Open [http://localhost:3000](http://localhost:3000) in two browser windows. Use the same room name and shared passphrase in both. The passphrase must be at least 12 characters.

If macOS's `/usr/bin/python3` is blocked by its Xcode license prompt, use the installed Command Line Tools interpreter directly:

```sh
/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9 server.py
```

Set `HOST=0.0.0.0` to make the development server reachable on your local network, or set `PORT` to change the port. Binding to a non-loopback host requires `ALLOWED_ORIGINS`, a comma-separated list of exact browser origins, for example `ALLOWED_ORIGINS=https://chat.example.com HOST=0.0.0.0 python3 server.py`. For public deployment, terminate HTTPS at a trusted reverse proxy and keep the app server behind it. Do not expose the app over plain HTTP on an untrusted network.

## Privacy and security model

- The browser derives a shared AES-256-GCM key from the room passphrase using PBKDF2-SHA-256 (310,000 iterations) and a room-specific salt.
- The browser encrypts each message with a fresh random 96-bit nonce. The server validates and relays encrypted message envelopes; it does not persist messages or receive the passphrase.
- The server temporarily holds a bounded in-memory relay buffer so connected browsers can poll for new encrypted messages. The buffer is discarded when the last room member leaves or the server stops.
- Room membership is not authenticated. Anyone who knows the room name and passphrase can read and send messages. Share credentials through a separate trusted channel.
- This is a small demo, not a professionally audited messaging system. It does not provide forward secrecy, verified identities, recovery, durable delivery, or protection against a compromised browser/device or malicious app host. The server can observe room names, connection counts, and traffic timing.
- Use a strong, unique passphrase. Production deployment requires HTTPS, secure operations, monitoring, and an independent security review.

## AI is optional and not end-to-end encrypted

AI is off until you configure a compatible chat-completions provider and check the disclosure. When you select **Ask AI**, only the text currently in the composer is sent directly from your browser to the endpoint you configured. The chat server does not proxy this request. The provider receives that prompt and may process it under its own privacy and retention policies. Any API key is held only in the current page and is not saved; local providers that need no key can be used without one. AI replies are encrypted before they enter the room.

The endpoint must support browser requests (CORS). HTTPS is required except for providers running on this same device at `localhost` or `127.0.0.1`.

## Tests

```sh
python3 -m unittest discover -s test -v
```
