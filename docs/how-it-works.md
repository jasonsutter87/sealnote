# How sealnote works

This page explains what happens to a secret from the moment it's written to the moment it disappears. The first half is plain language. The second half has the technical detail for anyone who wants to check it.

- [The short version](#the-short-version)
- [The journey of one note](#the-journey-of-one-note)
- [What each person can see](#what-each-person-can-see)
- [How a note disappears](#how-a-note-disappears)
- [Editing and deleting](#editing-and-deleting)
- [The technical detail](#the-technical-detail)

## The short version

1. The sender writes the secret, and **their browser** locks it with a password before anything is sent.
2. The server stores only the locked, scrambled version. It never sees the secret or the password.
3. The sender sends **a link** one way (email) and **the password** another way (a text message or a call).
4. The recipient opens the link, types the password, and **their browser** unlocks the note.
5. The note is then deleted from the server, and its bytes are overwritten so they can't be recovered.

The two-part rule is the point. Someone who gets into the email sees a link that opens nothing without the password. Someone who sees the text message has a password and nowhere to type it.

## The journey of one note

```mermaid
sequenceDiagram
    autonumber
    actor S as Sender
    participant SB as Sender's browser
    participant SV as sealnote server
    participant RB as Recipient's browser
    actor R as Recipient

    S->>SB: Paste the secret, choose a password
    Note over SB: Locks the secret here.<br/>Makes a random link key.
    SB->>SV: Scrambled note only
    SV-->>SB: Note id
    Note over SB: Link = id + link key (after #)
    S-->>R: Link, by email or Slack
    S-->>R: Password, by text or a call
    R->>RB: Open the link
    RB->>SV: Ask for note id (the part after # is never sent)
    SV-->>RB: Scrambled note
    R->>RB: Type the password
    Note over RB: Unlocks it here.
    RB->>SV: Proof it was opened
    Note over SV: Deletes the note and<br/>overwrites its bytes
```

### What the sender sees

Write the secret and choose a password. **Make one** creates a strong one you can read aloud.

![Compose screen](images/1-compose.png)

After sealing, the editor shows what the server actually got: scrambled text. You get two things to send separately, plus a private manage link to keep.

![Sealed screen](images/2-sealed.png)

### What the recipient sees

The link opens a page showing the scrambled note and a password box.

![A sealed note waiting for its password](images/3-reader-sealed.png)

The right password unlocks it in the browser. Copy it or download it as a `.env` file. By default the note is now gone from the server, so this tab holds the only copy.

![An opened note](images/4-reader-opened.png)

## What each person can see

| Who | Has | Sees |
|---|---|---|
| Sender | the secret | the secret, the link, the password, the manage link |
| Recipient | link + password | the secret, once |
| Someone with only the link | the link | scrambled text and a password box |
| Someone with only the password | the password | nothing to type it into |
| Someone with the page but a cut-off link | part of the link | scrambled text, and no password box at all |
| The server, its logs, its backups | the scrambled note | scrambled text. Never the password or the link key. |

If a link arrives with the part after `#` missing, the page says so instead of offering a password box:

![A link missing its key](images/5-no-key.png)

### Why the part after `#` matters

A link looks like this:

```
https://notes.example.com/n/dcSL4OwXRGGJE9TebTYISg#vgiwi_IAOZx2s3cX...
                           └──────── note id ───┘ └── link key ──────┘
```

Browsers never send the part after `#` (the "fragment") to the server. It isn't in the request, the server's logs, or the database. So the server can hand out the scrambled note, but it never holds the key to it.

## How a note disappears

A note disappears in one of three ways, whichever comes first:

| What | When |
|---|---|
| **Opened** | Right after the recipient unlocks it, if "Destroy after it's opened once" is on (the default). |
| **Expired** | After 1 hour, 1 day or 7 days, as chosen by the sender. |
| **Deleted** | When the sender presses Delete on the manage page, or the recipient presses "Delete it from the server now". |

After that, the link shows this:

![A note that's gone](images/6-gone.png)

"Gone" means gone. The row is deleted **and its bytes in the database file are overwritten with zeros**, and the database's side log is cleared, so nothing can be recovered from the disk. Expired notes are swept every minute, and again whenever the server starts.

**A stranger can't destroy a note before you read it.** Only someone who actually unlocked the note can trigger the self-destruct, because the server asks for proof that only a successful unlock produces.

**If the delete step fails, you are told.** After opening, the page asks the server to delete the note and retries a few times. If it still can't (the server is busy, or your connection dropped), the page says so in plain words, says the note is still on the server, and shows a **Delete it from the server now** button. It never shows "deleted" on a guess. If the sender edited the note while you were reading, the page loads the new version for you and deletes that.

**What "destroyed after opening" does and doesn't mean.** The note is decrypted in the reader's browser, so the server can't see a read happen. It only learns about it because the reader's browser says so, using the proof described above. That protects against everyone who comes later: once the note is deleted, a second person with the same link and password finds nothing. It does not stop someone who has both the link and the password from deliberately skipping the delete step (or going offline, or modifying the page's code) and keeping the note on the server until it expires. This is true of any end-to-end encrypted design, and no setting can change it. Two people can also both read it if they open it at the same moment. If the note must not be readable twice, keep the expiry short and send the link and password by different channels, so that nobody gets both.

## Editing and deleting

The sender's **manage link** opens a private page for the note.

![The manage page](images/7-manage.png)

- **Edit it:** type the password, change the text, save. The note is locked again in the browser, and the link and password already sent keep working.
- **Delete it now:** press twice. The link stops working.

The manage link carries its own separate key. It isn't part of the share link, so the recipient can't edit or delete through it.

## The technical detail

### Keys

```
linkKey   = 32 random bytes                     only in the share link, after #
salt      = 16 random bytes                     one per note, stored with it
pwKey     = PBKDF2-SHA256(password, salt, 600 000 iterations)
ikm       = linkKey || pwKey
encKey    = HKDF-SHA256(ikm, salt, "sealnote v1 enc")    AES-256-GCM key
proof     = HKDF-SHA256(ikm, salt, "sealnote v1 proof")  32 bytes
manageKey = 32 random bytes                     only in the manage link
```

The note is encrypted with AES-256-GCM, using a random 12-byte IV and `sealnote v1` as associated data. Everything runs in the browser through WebCrypto. The code is in [`public/crypto.js`](../public/crypto.js), about 130 lines.

### What the server stores

| Column | Contents |
|---|---|
| `id` | 16 random bytes, the note id in the URL |
| `envelope` | `{ v, kdf, iter, salt, iv, ct }`: the scrambled note and how to unlock it, minus the keys |
| `proof_hash` | SHA-256 of `proof` |
| `manage_hash` | SHA-256 of `manageKey` |
| `burn` | destroy after first open, yes or no |
| `created_at`, `expires_at` | times |

Separately, the server keeps daily usage totals (a date, a kind of event such as "sealed" or "read", and a number), so whoever runs it can see whether it's used. They hold no addresses and no note ids. See [Usage counts](self-hosting.md#usage-counts).

### API

| Request | Needs | Does |
|---|---|---|
| `POST /api/notes` | envelope, proof hash, manage hash, expiry | stores a note, returns its id |
| `GET /api/notes/:id` | nothing | returns the envelope (scrambled) |
| `POST /api/notes/:id/burn` | `proof` | deletes the note: only possible after unlocking it |
| `POST /api/notes/:id/edit` | `manageKey`, new envelope | replaces the note, keeps its expiry |
| `POST /api/notes/:id/delete` | `manageKey` | deletes the note |

Secrets are checked by comparing SHA-256 hashes in constant time. Create and read are rate limited per visitor (IPv6 per /64 block, and creates also per /48), wrong secrets on burn, edit and delete are limited too, and the server refuses new notes once a total size cap is reached.

### Why both a link key and a password?

With only a password, anyone holding the scrambled text, such as someone who copied the server's database, could try passwords offline as fast as their hardware allows. With the link key mixed in, they can't even begin without the link. With only a link key, anyone who saw the link (an email gateway, a forwarded message) could open the note. Needing both means that one leaked channel isn't enough.

### Limits

All of these are covered in [SECURITY.md](../SECURITY.md). The main one: like every browser-encryption app, sealnote trusts the server to deliver honest page code. If you can't trust whoever runs the server, run your own; [self-hosting](self-hosting.md) takes a few minutes.
