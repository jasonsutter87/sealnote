# sealnote

Send a secret (a `.env` file, an API key, a password) without pasting it into Slack.

Your browser seals the note before it leaves. The server only ever stores scrambled text. To open it, the reader needs **two things that travel separately**: the link and the password.

| Who | Has | Sees |
|---|---|---|
| Sender | the note | a share link, the password, and a private manage link |
| Reader | link + password | the note (then it can self-destruct) |
| Anyone else | the page, or the server's database | scrambled text, and nowhere to type a password |

- **Self-destruct** after the first open (on by default) and **expiry** after 1 hour, 1 day or 7 days.
- **Edit or delete** later through your private manage link. Edits keep the same link and password.
- **Gone means gone.** Expired, burned and deleted notes are overwritten with zeros in the database file, not just unlinked. A sweep runs every minute and at startup.
- **Zero runtime dependencies.** Node 22 and one SQLite file. Small enough to read in one sitting.

## Run it

```sh
npm start            # http://127.0.0.1:8787
```

Requires Node 22.13 or newer. Notes are stored in `./data/sealnote.db`.

## Self-host

```sh
docker compose up -d   # listens on 127.0.0.1:8787
```

Put it behind a TLS reverse proxy. Browsers only allow the crypto on `https://` or `localhost`. With [Caddy](https://caddyserver.com) that's three lines (see `Caddyfile.example`):

```
secrets.example.com {
	reverse_proxy 127.0.0.1:8787
}
```

| Variable | Default | |
|---|---|---|
| `PORT` | `8787` | |
| `HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | |
| `SEALNOTE_DATA` | `./data` (`/data` in Docker) | folder for the SQLite file |
| `TRUST_PROXY` | off | set `1` behind a proxy so rate limits see real client IPs |

Backups are optional and best skipped: the database holds only ciphertext that expires within 7 days, and a backup would keep notes the app has erased.

## How it works

```
linkKey   = 32 random bytes          → only in the URL after #, never sent to the server
pwKey     = PBKDF2-SHA256(password, salt, 600 000)
encKey    = HKDF(linkKey ‖ pwKey, salt, "enc")    → AES-256-GCM
proof     = HKDF(linkKey ‖ pwKey, salt, "proof")  → server keeps SHA-256(proof)
manageKey = 32 random bytes          → only in the sender's manage link; server keeps SHA-256
```

- Each note gets its own random salt, IV and link key.
- The part of a URL after `#` is never sent to a server. So the server, its logs and its database never see the link key or the password.
- With the link key missing, nobody can even start guessing passwords offline. If the link leaks too, a strong password still holds. The **Make one** button creates a 16-character one.
- **Burn** requires the proof, which only a successful decrypt produces. So a stranger who has the link can't destroy a note before the real reader opens it.
- **Edit and delete** require the manage key, which is never part of the share link.

See [SECURITY.md](SECURITY.md) for the threat model and its limits.

## Develop

```sh
npm install
npm test             # crypto + API (node:test)
npm run test:e2e     # browser flows (Playwright)
```

## License

MIT
