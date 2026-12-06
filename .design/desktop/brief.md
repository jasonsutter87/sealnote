# sealnote desktop flow

**Subject.** sealnote: password-sealed notes, encrypted in the browser. The server holds ciphertext only.

**Audience.** Two people:
- **Jason (sender),** a developer sending `.env` files and API keys to clients. He works on a laptop or a big monitor and pastes 5 to 40 lines of `KEY=value`.
- **The client (reader),** often non-technical. They open a link from an email, then type a password from a text message. They need to feel this is safe and simple.

**The page's one job.** Move a secret from sender to reader through two separate channels (link + password), then make it disappear.

**Screens (all need a desktop layout; mobile must keep working):**
1. Compose: secret, password (Make one / Show), expiry (1h/1d/7d), destroy-after-open, Seal it.
2. Sealed: share link (send by email/Slack), password (send by text/call), private manage link, expiry line, Seal another.
3. Reader, sealed: the ciphertext, password, Open, burn warning, expiry.
4. Reader, opened: plaintext, Copy, Download as .env, burned notice / Delete it from the server now.
5. Reader, edge states: gone (opened/expired), missing key (only scrambled text, no password box).
6. Manage: status (expires, burn mode), Edit it, Delete it now (press twice), unlock → editor → Save changes.

**Problem today.** One 720px column, so desktop looks like a stretched phone. Wide screens are wasted, the secret gets a cramped textarea, and the two-channel idea (the core safety rule) is just a list.

**Real content.** Use a realistic .env (DATABASE_URL, STRIPE_SECRET_KEY, etc.) and real copy from the app.
