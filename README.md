<p align="center"><img src="public/mark.svg" width="96" alt="sealnote: a wax seal with a folded note pressed into it"></p>

<h1 align="center">sealnote</h1>

<p align="center">A safe way to hand over passwords, API keys and <code>.env</code> files.<br>Not over Slack, not in an email, and gone once it's been read.</p>

---

## Got a sealnote link?

Someone has sent you something private, like a password or a set of keys. Here's how to open it.

1. **Open the link.** It came by email or chat. You'll see a scrambled note and a password box.
2. **Type the password.** It came separately, usually by text message or on a call.
3. **Copy it right away.** Press **Copy** or **Download** (a `.txt` file, or a `.env` file for settings files). By default the note is deleted from the server as soon as you open it, so the open tab holds the only copy.

![A sealed note waiting for its password](docs/images/3-reader-sealed.png)

![The note, opened](docs/images/4-reader-opened.png)

### If something looks wrong

| You see | What it means | What to do |
|---|---|---|
| "That password didn't work" | A typo, or the wrong password | Check it and try again. Wrong attempts don't destroy the note. |
| "This link is incomplete" | The end of the link (after `#`) got cut off when it was copied | Ask the sender to send the full link again. |
| "We couldn't delete this note from the server" | The note opened fine, but the delete step failed, so it is still on the server | Press **Delete it from the server now**. If it keeps failing, tell the sender. |
| "This note is gone" | It was already opened, or it expired | Ask the sender to seal it again. If you didn't open it yourself, tell them. |

### Is this safe?

Yes, and you don't have to take anyone's word for it.

- **The note is locked in the sender's browser** before it leaves their computer, and **unlocked in yours**. The server in between only ever holds scrambled text.
- **The link and the password travel separately.** Someone who sees the email has a link that opens nothing. Someone who sees the text message has a password with nowhere to type it.
- **It disappears.** Once it's opened or expired, the note is deleted and its bytes are overwritten, so nothing is left on the server to leak later. (The opening person's browser triggers the delete. Someone who has both the link and the password could deliberately skip it, so never send both the same way. [Details](SECURITY.md).)
- **The code is open.** Everything described here is in this repository.

The full walkthrough, with diagrams: **[How sealnote works](docs/how-it-works.md)**.

### Why not just Slack or email?

Messages in Slack and email are kept indefinitely. They're searchable, synced to every device, included in backups and exports, and readable by anyone who later gets into the account. A secret pasted there stays there. A sealnote can be read once and is then gone for good.

---

## Sending a secret

1. Paste the secret and choose a password. **Make one** creates a strong one you can read aloud.
2. Choose when it expires (1 hour, 1 day or 7 days), and whether it's destroyed after the first open.
3. Press **Seal it**. Send **the link** one way and **the password** another way.

![Sealing a note](docs/images/2-sealed.png)

Keep the **manage link** for yourself. It lets you edit the note (the link you sent keeps working) or delete it before it's opened.

## Running your own

sealnote is one small Node program with no dependencies and one SQLite file. There's a ready-made image for amd64 and arm64 (including Raspberry Pi):

```sh
docker run -d --name sealnote --restart unless-stopped \
  -p 127.0.0.1:8787:8787 -v sealnote-data:/data \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  ghcr.io/jasonsutter87/sealnote:latest
```

Or with Compose, using [`compose.example.yml`](compose.example.yml). Then put it behind HTTPS (a three-line Caddy config is included) and it's ready. Full guide: **[Self-hosting](docs/self-hosting.md)**.

**Try it first:** a demo runs at [sealnote.ztas.io](https://sealnote.ztas.io). For anything real, run your own: then you don't have to trust anyone's server but yours.

## Documentation

| | |
|---|---|
| [How it works](docs/how-it-works.md) | The life of one note, who can see what, the keys, the storage and the API |
| [Self-hosting](docs/self-hosting.md) | Docker, Node, HTTPS, settings, updates |
| [Security](SECURITY.md) | What it protects against, what it doesn't, how to report a problem |

## Developing

```sh
npm install          # test tools only; the app has no runtime dependencies
npm start            # http://127.0.0.1:8787
npm test             # crypto, API and storage tests (node:test)
npm run test:e2e     # browser tests (Playwright)
```

| Path | |
|---|---|
| `public/crypto.js` | All the encryption, in about 130 lines, the same in the browser and in tests |
| `public/*.html`, `*.js` | The three pages: seal (`/`), open (`/n/:id`), manage (`/m/:id`) |
| `server.js` | HTTP server and SQLite storage |
| `test/`, `e2e/` | Unit and API tests, and browser tests |

## License

[MIT](LICENSE)
