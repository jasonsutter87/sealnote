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

## Hardening already in place
- Strict CSP (`script-src 'self'`, no inline script, `frame-ancestors 'none'`), `no-referrer`, `no-store`, `nosniff`.
- After opening, the key is removed from the address bar and browser history.
- Erased data is erased: SQLite `secure_delete` zeroes removed rows, and the WAL is checkpointed and truncated after every sweep, burn and delete. Expired notes are swept every minute and at startup.
- Rate limits on create, read and burn/edit/delete. Constant-time hash checks.
- The Docker image runs as a non-root user, works on a read-only filesystem and drops all capabilities.
