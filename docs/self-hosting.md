# Self-hosting sealnote

sealnote is one small Node program and one SQLite file. No other services, no accounts, no dependencies at run time.

## What you need

- A server or VM you control, with Docker (or Node 22.13+).
- A domain name pointing at it, for HTTPS.
- **HTTPS is required.** Browsers only allow the encryption on `https://` addresses or `localhost`. On plain `http://` the Seal it button won't work.

## Option 1: Docker (recommended)

A ready-made image is published for amd64 and arm64 (Raspberry Pi, ARM servers) at `ghcr.io/jasonsutter87/sealnote`. `:latest` follows `main`, and each release also gets a version tag such as `:1.0.0`, which you can pin.

**One command:**

```sh
docker run -d --name sealnote --restart unless-stopped \
  -p 127.0.0.1:8787:8787 -v sealnote-data:/data \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  ghcr.io/jasonsutter87/sealnote:latest
```

Behind a proxy or tunnel, add `-e TRUST_PROXY=1` or `-e TRUST_PROXY=cloudflare` (see [the table below](#which-trust_proxy-value-do-i-need)).

**With Compose:** download [`compose.example.yml`](../compose.example.yml) and run `docker compose -f compose.example.yml up -d`.

**Or build it yourself** from a clone, with the repo's own compose file:

```sh
git clone https://github.com/jasonsutter87/sealnote.git
cd sealnote
docker compose up -d --build        # listens on 127.0.0.1:8787
```

Both compose files lock the container down: a read-only filesystem, all capabilities dropped, no privilege escalation, a non-root user, and memory and process limits. Notes live in the `sealnote-data` volume.

Then put a TLS reverse proxy in front. With [Caddy](https://caddyserver.com), which gets and renews the certificate for you:

```
secrets.example.com {
	reverse_proxy 127.0.0.1:8787
}
```

That file is also in the repo as [`Caddyfile.example`](../Caddyfile.example). nginx, Traefik or any other proxy works the same way.

**No public IP, or don't want to open ports?** A [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) works well: it connects out from your server, and Cloudflare serves HTTPS. Point it at `http://localhost:8787` and set `TRUST_PROXY=cloudflare`.

### Which `TRUST_PROXY` value do I need?

Rate limits are per visitor. Behind a proxy, sealnote can only see the visitor's address if the proxy reports it, and it must believe only a proxy it can trust. Pick the row that matches how traffic reaches the container:

| How visitors reach sealnote | `TRUST_PROXY` |
|---|---|
| Straight to the port, or you are just trying it out | leave it unset (the default) |
| Through Caddy, nginx, Traefik or another reverse proxy you run | `1` |
| Through Cloudflare, or a Cloudflare Tunnel | `cloudflare` |

> **Behind a proxy or tunnel you MUST set `TRUST_PROXY`.** If you leave it unset behind Caddy, nginx, Traefik or a Cloudflare Tunnel, every visitor looks like the proxy: the whole site then shares one allowance of 30 new notes per 10 minutes, and it will look like an outage. Set `TRUST_PROXY=1` or `TRUST_PROXY=cloudflare` as in the table, and check with two different visitors.

**Never set it to anything but unset unless only that proxy can reach the port.** With `1` or `cloudflare`, the address comes from a header, and anyone who can connect to the port directly can write that header and slip past every rate limit. That is why compose publishes the port on `127.0.0.1` only. Don't change that to `0.0.0.0` or run `docker run -p 8787:8787`, and keep your firewall closed on 8787.

Two safety nets:

- An unrecognised value (a typo like `cloudfare`) stops the server at startup with a clear message instead of silently switching the limits off.
- Optionally set `TRUSTED_PEERS` to a comma-separated list of the addresses or ranges your proxy connects from (for example `127.0.0.1` or `172.18.0.0/16` for a Docker network). A typo stops the server at startup, and setting it without `TRUST_PROXY` logs a warning because it would do nothing. The header is then believed only on connections from those addresses. Leave it empty if you can't pin the address, such as a proxy in another Docker container.

With the compose file, set the value in your shell or a `.env` file next to it, for example `TRUST_PROXY=cloudflare docker compose up -d`. It is off unless you do.

## Option 2: Node directly

```sh
git clone https://github.com/jasonsutter87/sealnote.git
cd sealnote
npm start                   # http://127.0.0.1:8787
```

No `npm install` is needed to run it: there are no runtime dependencies. (`npm install` only fetches the test tools.)

## Settings

| Variable | Default | What it does |
|---|---|---|
| `PORT` | `8787` | Port to listen on |
| `HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | Address to listen on |
| `SEALNOTE_DATA` | `./data` (`/data` in Docker) | Folder for `sealnote.db` |
| `TRUST_PROXY` | off | Behind a reverse proxy, so rate limits see each visitor's real IP instead of the proxy's. `1` (or `true`) reads the last `X-Forwarded-For` entry (the one your proxy added). `cloudflare` reads `CF-Connecting-IP`. Any other value stops the server at startup. Read [which value you need](#which-trust_proxy-value-do-i-need) first. |
| `TRUSTED_PEERS` | empty | Comma-separated addresses or CIDR ranges your proxy connects from. When set, `TRUST_PROXY` headers are believed only from those addresses. |
| `SEALNOTE_MAX_STORAGE_MB` | `256` | About how much note data the server will hold (each note counts its size plus a small fixed overhead). When it is full, new notes are refused with "this sealnote server is full right now" until notes expire or are opened. Reading, opening and deleting keep working, and so do edits that don't make a note bigger. Budget the disk at about twice this number, since SQLite files carry extra pages. |
| `SEALNOTE_MAX_SHARE_MB` | one sixteenth of the cap (16 with the default) | How much one network (an IPv6 /48, or one IPv4 address) may have stored at once. Stops one source filling the cap. The last 20% of the cap is kept for networks that have nothing stored yet. Remembered in memory only, so a restart forgets who owns what. |
| `SEALNOTE_SWEEP_MS` | `60000` | How often expired notes are erased, in milliseconds |

## Abuse and limits

sealnote is anonymous: anyone who can reach a public instance can seal a note. The limits that keep one visitor from filling it up:

- 30 new notes per 10 minutes per visitor, and 300 per 10 minutes for a whole IPv6 /48 delegation. IPv6 visitors are counted per /64 block first, so switching addresses inside one home connection doesn't help. Someone with many separate networks, a botnet or a pool of proxies can still get past per-address limits, which is why the storage limits below exist.
- A note is at most about 64 KB (a large `.env` is around 10 KB).
- No one network can hold more than `SEALNOTE_MAX_SHARE_MB` of notes at once, so one visitor can't use up the whole cap.
- The `SEALNOTE_MAX_STORAGE_MB` cap above, for everyone together. A determined attacker with many networks can still fill it and make a public instance refuse new notes for as long as their notes live (up to 7 days). Existing notes stay safe and readable. If that matters to you, keep note creation private (see below).
- Edits are limited to 10 per minute per note.
- Wrong secrets on open and delete are limited per visitor. Right ones never are for opening and deleting, so nobody can use up your readers' allowance by sending junk.

If your instance is only for clients, put it behind something that keeps strangers out (a VPN, Cloudflare Access, or basic auth on the create page).

## Checking it works

```sh
curl https://secrets.example.com/healthz     # {"ok":true}
```

Then seal a test note, open it in a private window, and check that the link stops working afterwards.

## Usage counts

sealnote keeps daily totals of page loads and of notes sealed, read, edited, deleted and expired, for about a year. Each total is a date, a kind of event and a number: no addresses, no note ids, nothing about who. They're written once a minute and never leave the server. To see them:

```sh
docker exec sealnote node server.js stats                     # docker run
docker compose exec sealnote node server.js stats             # Compose
node server.js stats                                          # Node directly
```

Add `--days 90` for a longer period, or `--json` for machine-readable output. If your terms page promises anything different, update it.

## Backups

**Skip them for this app.** The database holds only scrambled notes that expire within 7 days, and a backup would keep copies of notes the app has erased. If your host snapshots volumes automatically, leave this volume out.

## Updating

With the published image:

```sh
docker pull ghcr.io/jasonsutter87/sealnote:latest
docker rm -f sealnote && docker run …                 # the same command as before
docker compose -f compose.example.yml pull && docker compose -f compose.example.yml up -d   # or, with Compose
```

From a clone:

```sh
git pull
docker compose up -d --build
```

The database upgrades itself on start. Notes that expired while the server was down are erased as soon as it starts.

## Running it for clients

- **Write your own terms.** `/terms` serves `public/terms.html`, which describes the demo instance: who runs it, the network provider in front of it, where to report abuse. Edit it to match how you run yours, or delete the link from the three page headers.
- Use a domain your clients will recognize, such as `secrets.yourcompany.com`. Links from an unfamiliar domain look like phishing.
- Tell clients once how it works: a link by email, a password by text. The [README](../README.md#got-a-sealnote-link) is written for them, so you can send them there.
