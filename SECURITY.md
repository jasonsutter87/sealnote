# Security

## Reporting

Please report vulnerabilities privately through GitHub's **Report a vulnerability** button on this repository, not in a public issue.

## Threat model

**Protects against**
- A server operator, a database leak, a backup leak or server logs: they hold only ciphertext, a salt and IV, and hashes of the burn proof and the manage key.
- Someone who gets the share link but not the password, for example from email or a chat log.
- Someone who gets the password but not the link.
- A stranger burning, editing or deleting a note they can't open.

**Does not protect against**
- **A malicious or compromised server serving altered JavaScript.** All browser-crypto web apps share this limit. If you can't trust the host, run your own copy: it's what self-hosting is for.
- A compromised sender or reader device (malware, a hostile browser extension).
- Both the link and the password going through the same channel. Send them two different ways.
- Weak passwords combined with a leaked link. PBKDF2 at 600k iterations slows guessing; it can't save `password1`.
- Copies outside the app: your own backups or filesystem snapshots of the data volume, and SSD wear-levelling below the filesystem.
- A reader keeping a copy. Once someone has read a secret, rotate it if it matters.
- **"Destroy after it's opened once" is a promise the reader's browser keeps, not one the server can enforce.** The note is decrypted in the browser, so the server can't see a read. It deletes the note when the browser presents the proof from a successful unlock. That protects against later readers. It does not protect against someone who holds both the link and the password and deliberately skips the delete step: they can read the note and leave it in place until it expires, and the real recipient would see nothing wrong. Two people can also read it if they open it at the same moment. If a note must never be read twice, use a short expiry and keep the link and password apart.
- **Abuse of a public instance.** Anyone can seal any text and send a link that carries your domain's trust. The reader page says the note was written by the sender and that sealnote never asks for a login, payment or command, but it can't judge the content. If you run a public instance, expect phishing attempts and decide how to handle abuse reports.

## Hardening already in place
- Strict CSP (`script-src 'self'`, no inline script, `frame-ancestors 'none'`), `no-referrer`, `no-store`, `nosniff`.
- After opening, the key is removed from the address bar and browser history.
- Erased data is erased: SQLite `secure_delete` zeroes removed rows, and the WAL is checkpointed and truncated after every sweep, burn, edit and delete. Expired notes are swept every minute and at startup.
- Rate limits on create and read, and on wrong secrets for burn/edit/delete (a right secret is never blocked, so junk traffic can't stop a real reader from deleting their note). IPv6 visitors are limited per /64 block, and creates also per /48 delegation. Limits slow one source down; they can't stop an attacker with many networks. Constant-time hash checks.
- A total storage cap (`SEALNOTE_MAX_STORAGE_MB`) so nobody can fill the disk, a per-network share of it (`SEALNOTE_MAX_SHARE_MB`) with a reserve for newcomers so one source can't lock everyone out, 64 KB notes, 10 edits a minute per note, and clean 507/503 answers when the disk is full or the database is unavailable. The expiry sweep can't crash the server.
- `TRUST_PROXY` is validated at startup and off by default. Set it only to the value that matches your proxy, and only when nothing but that proxy can reach the port (see [self-hosting](docs/self-hosting.md#which-trust_proxy-value-do-i-need)). Otherwise visitors could forge the address the rate limits use.
- Only a sane PBKDF2 iteration range (100k to 1M) is accepted, and the reader's browser refuses anything outside it, so a hostile note can't hang a recipient's tab.
- After you open the manage page, its keys are removed from the address bar and history, like the reader page does.
- The Docker image runs as a non-root user, works on a read-only filesystem and drops all capabilities.
