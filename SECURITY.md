# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Report vulnerabilities privately through
GitHub: *Security* tab → *Report a vulnerability* (private security advisory).
You should get an answer within a week. Never paste your Cookidoo credentials,
tokens or cookies into an issue, advisory or log excerpt.

## Supported versions

Only the latest release receives security fixes.

## Threat model in short

- **This server holds your Cookidoo password.** Cookidoo has no OAuth for third-party
  apps, so the server logs in with your real credentials. Use a unique password for
  Cookidoo.
- **Run it locally over stdio** (the default). The MCP client starts it as a child
  process; nothing listens on the network.
- **HTTP mode** (`--transport http`) binds to `127.0.0.1` by default. Binding to any other
  host requires `COOKIDOO_MCP_TOKEN` (at least 32 random characters; the mode for several people
  has a sign-in instead), which every request must send as `Authorization: Bearer <token>`.
  The server refuses to start otherwise.
  Without a token, requests must carry a loopback `Host` and, if any, a loopback `Origin`
  (DNS-rebinding protection; FastMCP does not check either). WebSocket requests are refused.
  Only use it on a trusted network; it does not terminate TLS itself, so put it behind a
  TLS reverse proxy if it leaves the machine. `/health` returns only `{"status":"ok"}`.
  Note: `fastmcp run … --transport http` bypasses these checks; use `server.py` instead.
- **Mode for several people** (`COOKIDOO_MCP_ACCOUNTS=1`, see the README). It is reachable from
  the internet, and anyone can register a client and open the login page. In short:
  - *OAuth:* authorization code with PKCE (S256 only, never assumed), and exactly one callback
    address, Claude's, checked at registration and authorization. Codes work once, for 60
    seconds, only for their client, callback and challenge; a verifier must have the form RFC 7636
    asks for. Refresh tokens are replaced on use and bound to their client. A replaced one can be
    repeated for 60 seconds, in case the answer got lost, but not once a token it led to was
    renewed; then all others of that sign-in end at once. The server fetches no address a client
    names (no client ID metadata documents).
  - *Nothing to fill up:* registrations and authorizations under way are signed, not stored.
    They cannot use up space or push out anybody's sign-in. Registrations therefore do not
    expire; one alone gives no access. The signing key (`server.key`) opens no sign-in.
  - *Passwords* are used for one login at Cookidoo and dropped. Addresses not on the list never
    reach Cookidoo; upper case and space around an address do not matter, space inside does. They
    get the same answer as a wrong password, after at least 3 seconds. What
    can still hint at the list: a login at Cookidoo that takes longer than that, and an outage,
    which only allowed addresses can notice.
  - *Failed logins:* 5 per address in 15 minutes, counted for every address, also for parallel
    attempts. Anyone who knows an address can lock new sign-ins for it this way; existing access
    goes on. The count is in memory and starts anew with the server. Up to 50,000 addresses that
    are not allowed are remembered; beyond that the oldest are forgotten, never allowed ones.
  - *Floods of logins:* at most 200 at the same time, over all addresses. More are turned away at
    once, without asking Cookidoo. A flood can keep people from signing in while it lasts, but
    does not touch existing access.
  - *Login page:* no external files, script and style only by hash, no framing, `no-store`,
    `no-referrer`; the form is bound to the browser that opened it.
  - *Behind a proxy:* `Host` and `Origin` must match the public address. `X-Forwarded-*` headers are
    ignored. There is no limit per IP address: do that in the proxy if you need it.
  - *On disk* are only encrypted Cookidoo tokens. The key is in the tokens Claude holds, so the data
    folder and the environment do not open them. Requests are not logged, because authorization
    addresses do not belong in a log.
  - *What it does not protect from:* the administrator of the server, who could change it to
    record passwords, and whoever ends TLS in front of it. Passwords and tokens are in memory in
    plain text while they are used.
- **TLS certificate verification is always on** for connections to Cookidoo. There is no
  switch to disable it, and CI fails on code that would.
- **Secrets are redacted** from logs and from error messages returned to the model
  (password, tokens, `Authorization` headers, cookies). With several people, logs are masked
  with everybody's values, but an error message only with those of the person asking: otherwise
  it would tell whether a value they sent is on the list or in use by someone else. Login tokens
  stay in memory, except in the mode for several people, which stores them encrypted.
- **Recipe content is untrusted input.** Recipe names, steps, notes and collection names
  come from Cookidoo and from other users. Tools return them as data; a malicious recipe
  could still try to instruct the model (prompt injection). Keep your MCP client's
  approval prompt on for write tools.
- **Image upload** is the only tool that reads a local file and sends it out. It is disabled
  unless `COOKIDOO_IMAGE_DIRS` lists the folders it may read; paths are resolved (symlinks
  included) and must stay inside them; only JPEG/PNG/WebP up to 10 MB and 50 megapixels;
  images are re-encoded to JPEG without metadata; the upload goes only to Cookidoo's fixed
  Cloudinary endpoint, signed by Cookidoo, without Cookidoo credentials.
- **Backup** (`backup.py`) only reads from Cookidoo. It never puts IDs from Cookidoo into a
  file path without checking them, writes files readable only by the user, and keeps the
  credentials in the env file, as the server does. The backup holds private recipes and
  Vorwerk's recipes: keep it private.
- **Input validation:** IDs are checked against `^[A-Za-z0-9_-]{1,64}$` before they are put
  into a URL; list inputs are capped.
- **Live tests** run against a dedicated test account only: they read `COOKIDOO_TEST_*`, never
  `COOKIDOO_EMAIL`, and refuse to run with the same account. In CI the credentials are
  secrets of the `live` environment, which only `main` may use; the workflow never runs for
  pull requests, and checks every tool output and log record for the password and tokens.
- **Supply chain:** dependencies are capped and locked (`uv.lock`), audited with
  `pip-audit`, updated through Dependabot; GitHub Actions are pinned by commit SHA.
  Docker images are signed keyless with cosign; release files carry build provenance
  (see the README for the verify commands). Releases run the full CI first.
