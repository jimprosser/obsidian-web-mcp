# obsidian-web-mcp

A secure, remote-accessible MCP server that gives LLMs read/write access to your Obsidian vault from anywhere -- your desktop, your phone, a hotel Wi-Fi network. Unlike local-only Obsidian MCP servers, this one runs over HTTPS with real authentication, so Claude (or any MCP client) can reach your vault whether you're at your desk or not.

It reads and writes markdown files on disk, parses YAML frontmatter, maintains an in-memory frontmatter index for fast queries, and handles full-text search -- all behind OAuth 2.0 authentication and a Cloudflare Tunnel that never exposes your machine directly to the internet.

## Why This Exists

There are many Obsidian MCP servers. Most are local stdio servers -- they work when Claude Code is running on the same machine as your vault. That's useful, but it means:

- **Claude.ai (web) can't reach your vault.** The browser-based Claude has no way to connect to a local stdio server.
- **Claude on your phone can't reach your vault.** Same problem.
- **If you use Obsidian Sync, local MCP servers can corrupt files.** Non-atomic writes create partial files that Sync propagates to every device.

This server solves all three. It runs as a persistent HTTP service on the machine where your vault lives, tunneled securely through Cloudflare, and authenticates via OAuth 2.0 -- the same protocol Claude uses for Gmail, Google Calendar, and other integrations. The result: your vault becomes a first-class MCP connector available everywhere Claude is.

## Architecture

```
+----------+     +------------+     +-----------------+     +------------------+
| Obsidian | <-> | Filesystem | <-> | obsidian-web-mcp| <-> | Cloudflare       |
| (app)    |     | (*.md)     |     | (MCP over HTTPS)|     | Tunnel           |
+----------+     +------------+     +-----------------+     +------------------+
                                                                   |
                                                            +------+-------+
                                                            | Claude       |
                                                            | (web/desktop/|
                                                            |  mobile)     |
                                                            +--------------+
```

Your vault files never leave your machine. Cloudflare Tunnel creates an outbound-only connection from your server to Cloudflare's edge -- no inbound ports opened, no public IP exposed, no port forwarding. Claude connects to the Cloudflare edge, which relays requests through the tunnel to your server.

Obsidian and the MCP server both operate on the same directory of markdown files. The server uses atomic writes (write-to-temp-then-rename) so Obsidian Sync and the server never conflict.

## Security Model

This is a server that provides network access to your personal notes. Security is not optional.

**A human logs in before any client is authorized.** Connecting a client uses the OAuth 2.0 authorization-code + PKCE flow, which opens a browser at `/oauth/authorize`. There, you must sign in with `VAULT_OAUTH_USERNAME` / `VAULT_OAUTH_PASSWORD` before the server issues an authorization code -- the password is required on every authorization. Every subsequent MCP tool call is then validated against a bearer token. No authorization code is issued to an unauthenticated visitor, and no request reaches a tool function without a valid token. **If `VAULT_OAUTH_PASSWORD` is not set, the server fails closed and refuses to authorize anyone** -- there is no anonymous auto-approve.

**Failed logins and client registrations are rate-limited, globally.** After 10 failed password attempts within 15 minutes, `/oauth/authorize` refuses every login, the correct password included, until the window passes; `/oauth/register` accepts at most 20 registrations an hour. The trade-off: someone hammering the login can hold it closed for the owner for that long, but tokens already issued keep working, so connected clients are unaffected.

**Your vault is never exposed directly to the internet.** The recommended deployment uses a Cloudflare Tunnel -- an outbound-only encrypted connection. Your machine opens no inbound ports, and the server itself binds to loopback (`127.0.0.1`) by default. The login above is the authentication boundary; you can additionally layer Cloudflare Access (SSO, device posture, IP restrictions) on top for defense in depth.

### Cloudflare Access mode (opt-in)

Instead of the built-in password login + static bearer token, you can hand
authentication entirely to **Cloudflare Access**. Cloudflare authenticates the user at
its edge (per-identity SSO / one-time-PIN) and, on every request it forwards through the
tunnel, injects a signed `Cf-Access-Jwt-Assertion` header carrying the caller's identity.
The server's only job is to verify that header.

**Enable it** by setting **both** of these (both-or-neither — if either is unset the mode
is off and the server behaves exactly as it does by default):

| Setting | Description |
|---------|-------------|
| `VAULT_MCP_CF_ACCESS_TEAM_DOMAIN` | Your Cloudflare team domain, e.g. `myteam.cloudflareaccess.com` (a bare `myteam` or a full URL is accepted). |
| `VAULT_MCP_CF_ACCESS_AUD` | The Access application **audience (AUD)** tag from the Cloudflare dashboard. |

Install the extra:

```bash
pip install 'obsidian-web-mcp[cloudflare-access]'
```

The base install already pulls PyJWT (via `mcp`); the extra's job is to enforce the
**version floor** (`pyjwt>=2.14`, where JWKS redirect rejection, unknown-kid refresh
rate-limiting, and cache-preserve-on-fetch-error are all in place) and to add
`cryptography` for RS256 verification.

#### Setting up Cloudflare (Managed OAuth)

This walkthrough exposes the server through a Cloudflare Tunnel and puts Cloudflare
Access + Managed OAuth in front of it, so an MCP client (e.g. Claude) authenticates
against Cloudflare and Cloudflare injects the `Cf-Access-Jwt-Assertion` header the server
verifies. It also shows where the two settings above come from.

1. **Create the Access application.** In the Cloudflare dashboard go to
   **Access → Access Controls → Create new application → Self-hosted and private →
   Private destinations**. Set the **subdomain** (e.g. `my-vault-mcp`), the **domain** to
   one you own (`domain-you-own.com`), and leave the **path** empty. This is the public
   hostname (`my-vault-mcp.domain-you-own.com`) that your Cloudflare Tunnel forwards to the
   server on loopback.
2. **Enable an identity provider.** For the simplest setup, use the built-in
   **`onetimepin`** provider, which emails a one-time code — enable it under
   **Access → Identity providers**. (Any other SSO provider works too.)
3. **Restrict who can get in.** Add an Access **policy** that allows only your own email
   address (an *Allow* rule with an `Emails` / `Include` condition). This is your
   per-identity, revocable gate — kill it in the dashboard to cut off access, no redeploy.
4. **Enable Managed OAuth.** On the application's **Advanced settings** tab, turn on
   **Managed OAuth** (it is opt-in for self-hosted applications). In **Allowed redirect
   URIs** — the allowlist for dynamically-registered OAuth clients; entries must use
   `https` and may end in `/*` — add the Claude client callbacks:
   - `https://claude.ai/api/mcp/auth_callback`
   - `https://claude.com/api/mcp/auth_callback`
5. **Set sensible token lifetimes** (also on **Advanced settings**). Cloudflare uses two
   durations: **Access token lifetime** (how long each token authenticates a request;
   default is short, 5–15 min) and **Grant session duration** (how long the refresh token
   lives; Cloudflare suggests 1–2 weeks for agent/CLI use). Raise the **Grant session
   duration** so clients are not forced to re-authenticate too often — the refresh happens
   silently while Cloudflare re-evaluates your policy on each new token.
6. **Copy the two server settings.** Take the **AUD** from the application's **AUD tag**
   tab → `VAULT_MCP_CF_ACCESS_AUD`. Find your **team domain** under **Access → Settings**
   (it looks like `something.cloudflareaccess.com`) → `VAULT_MCP_CF_ACCESS_TEAM_DOMAIN`.

Cloudflare's own guidance confirms the origin's role here: for MCP applications, "the MCP
server must validate the Access JWT sent in the `Cf-Access-Jwt-Assertion` header" — which
is exactly what this mode does (RS256 signature against the team's rotating keys at
`/cdn-cgi/access/certs`, plus `iss`/`aud`/`exp`). See Cloudflare's
[Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)
and [Validate JWTs](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
docs for the authoritative reference.

Also set `VAULT_MCP_ALLOWED_HOSTS` to that public hostname (e.g.
`my-vault-mcp.domain-you-own.com`) — the transport's host-allowlist is still enforced in
this mode. In Claude, add the MCP server using the public URL; Cloudflare's Managed OAuth
handles the login and forwards authenticated requests to the origin.

When the mode is **on**:

- Every request (except the `/health` liveness probe) must carry a valid
  `Cf-Access-Jwt-Assertion`. The server verifies its **signature, expiry, audience, and
  issuer** against Cloudflare's published keys (`https://<team-domain>/cdn-cgi/access/certs`).
  Anything missing, malformed, expired, wrong-signature, or wrong-audience is rejected
  with `401`. It **fails closed** — there is no fallback to unauthenticated access or to
  the static bearer.
- The app's **own OAuth flow is not served**: the `/oauth/*` routes and the
  `/.well-known/oauth-*` discovery endpoints are not mounted, and `VAULT_MCP_TOKEN` is not
  accepted. Cloudflare is the sole auth authority, so there is no public password endpoint
  to brute-force.
- The audit log records the caller's **identity** instead of a shared-token hash: the
  token's `email` claim, or for service tokens its `common_name` (their `sub` is empty),
  falling back to `sub`. In this mode the audit record's `client_id` field is that
  **plaintext identity** and `token_id_hash` is its hash.

> **Run it behind Cloudflare — keep the origin unreachable directly.** The signature
> proves the token is *authentic* (Cloudflare minted it for your team + AUD, and the
> server rejects anything else); it does **not** prove the *request* transited Cloudflare.
> An attacker cannot forge a token — they lack Cloudflare's signing key — but a valid,
> unexpired assertion is just a bearer string. If one leaks (logs, a proxy, a compromised
> client) or is replayed by a lower-trust user, hitting the origin directly would validate
> it while bypassing Cloudflare's **Access policy** (per-identity allow-list, device
> posture, IP rules), its **rate-limiting / bot protection**, and the containment of the
> token's replay window. The edge is what enforces the policy; the origin only checks
> authenticity. So keep the server on loopback behind the Cloudflare Tunnel (the default),
> with `VAULT_MCP_FORWARDED_ALLOW_IPS` trusting only the local proxy — that, not the
> signature check, is what makes the policy binding.

**Path traversal is blocked at the filesystem layer.** Every file operation resolves paths against the vault root directory and rejects any attempt to escape it -- `..` traversal, symlink following, null byte injection, and dotfile access (`.obsidian`, `.git`, `.trash`) are all caught before they reach the filesystem. The server will never read or write outside your vault directory.

**Writes are atomic.** Every file write goes to a temporary file first, then atomically replaces the target via `os.replace()`. This guarantees that neither Obsidian nor Obsidian Sync ever sees a partially-written file -- the operation either completes fully or doesn't happen at all.

**Safety limits prevent abuse.** Writes are capped at 1MB per file, batch operations at 20 files per request, and search results at 50 matches. Deletions are soft -- files move to `.trash/` rather than being permanently removed, matching Obsidian's own behavior. The delete tool also requires an explicit `confirm=true` parameter as a safety gate.

**The signed upload route is the one unauthenticated write path, it is off unless configured, and it is narrow.** It exists only when `VAULT_UPLOAD_URL_SECRET` is set. Only `POST /upload/<id>` with exactly one id segment skips the bearer check; the URL's HMAC signature is the authorization. The grant (id, signature, expiry, single use) is validated before a single body byte is read, the body streams to a temp file outside the vault and is cut off at the grant's size cap, and the grant is checked again immediately before the file is placed. `/upload` is reserved: `VAULT_MCP_PATH` cannot be mounted under it, and an extension route whose path is `/upload` or starts with `/upload/` is rejected at startup, literal or parameterized. Committed uploads are audited and fire write events; refused requests are only logged. The signature is redacted from the access log.

**The signed download route is the one unauthenticated read path, it is off unless configured, and it is narrow.** It exists only when `VAULT_DOWNLOAD_URL_SECRET` is set, with no fallback to the upload secret or `VAULT_MCP_TOKEN`. Only `GET /download/<id>` with exactly one id segment skips the bearer check. The URL carries the whole grant, signed: the path, the file's identity (device, inode, size, mtime) and the expiry; the server keeps no state. The tool resolves the path with the same guard as `vault_read`; the route resolves it again, opens the file once, and serves from that handle only if it is the file the URL names, so a file replaced, moved or changed before the open serves nothing. The open handle does not freeze the contents: a write into the same file after the open is served as written. No HEAD and no Range. The response is always an attachment with `nosniff`, a sandboxing CSP and `no-store`, so a vault's HTML or SVG never renders on this origin. `/download` is reserved like `/upload`, and both signed routes sit ahead of extension routes, so a path of their shape always reaches the signed handler. Downloads are audited as reads when reads are audited. A signature is redacted from the access log on any path.

**Hardlinked files are refused on read.** Files with more than one hardlink (`st_nlink > 1`) cannot be read or returned by text search, including frontmatter excerpts. Legitimate in-vault hardlinks are not supported.

## Reporting Security Issues

Found a vulnerability? Please report it privately rather than opening a public issue or pull request. This repository has [private vulnerability reporting](https://github.com/jimprosser/obsidian-web-mcp/security/advisories) enabled: open the repo's **Security** tab and click **Report a vulnerability**. I'll acknowledge the report, coordinate a fix, and credit you in the resulting advisory. Please hold public disclosure until a patch is available.

## Tools

| Tool | Description |
|------|-------------|
| `vault_read` | Read a file, returning content, metadata, and parsed YAML frontmatter |
| `vault_batch_read` | Read multiple files in one call; handles missing files gracefully |
| `vault_write` | Write a file with optional frontmatter merging; creates parent dirs; `overwrite: false` for create-only (never replaces, also under concurrent calls) |
| `vault_request_upload_url` | Get a short-lived, single-use signed URL, then `POST` a file's raw bytes to it. For images and PDFs too large to send base64-encoded through `vault_write_binary`; the bytes never pass through the conversation. See [Signed uploads](#signed-uploads) |
| `vault_request_download_url` | Get a short-lived signed URL, then `GET` a file's raw bytes from it (curl, a script). For images, PDFs and any other file `vault_read` can reach; the bytes never pass through the conversation. Returns the size. See [Signed downloads](#signed-downloads) |
| `vault_write_binary` | Write an allowed binary file (image/PDF) to the vault from base64 content; enforces a media-type allowlist (declared type/extension, not byte-sniffed) and size cap, writes atomically |
| `vault_edit` | Patch a file with ordered exact text replacements (token-efficient partial edits); supports dry-run diff previews, and an opt-in `replace_all` per edit for renaming a term across a note; `include_diff: false` leaves the diff out of an applied edit's result (a dry run always shows it) |
| `vault_append` | Append content to the end of a file without resending the existing body; creates the file when missing |
| `vault_batch_frontmatter_update` | Update YAML frontmatter fields on multiple files without touching body content |
| `vault_search` | Full-text search across vault files, matching note names/paths as well as contents (uses ripgrep if available, falls back to Python) |
| `vault_search_frontmatter` | Query the in-memory frontmatter index by field value, substring, or field existence |
| `vault_semantic_search` | **Off by default.** Find notes by meaning rather than keyword, ranked by similarity, with each note's title and an excerpt; runs a local embedding model. See [Semantic search](#semantic-search) |
| `vault_list` | List directory contents with recursion depth, glob filtering, and file/dir toggles |
| `vault_move` | Move or rename a file or directory within the vault, repointing the links that pointed at it the way Obsidian does on a rename; `dry_run` previews the link rewrites with a diff per file |
| `vault_delete` | Soft-delete a file by moving it to `.trash/` (requires explicit confirmation) |
| `vault_canvas_read` | Read an Obsidian `.canvas` file and return its parsed nodes and edges |
| `vault_canvas_add_node` | Append a node to a `.canvas` file (created if missing); generates an id when omitted and preserves unknown node fields |
| `vault_canvas_add_edge` | Append an edge to an existing `.canvas` file; both endpoints must reference existing node ids |
| `vault_daily_note_path` | Resolve today's daily-note path from the configured folder/format |
| `vault_daily_note_read` | Read today's daily note; returns an error (does not create it) when missing |
| `vault_daily_note_append` | Append to today's daily note, creating it from the template when missing |
| `vault_analytics_summary` | Compact vault-hygiene summary: counts and examples of missing frontmatter, broken wikilinks, near-duplicate tag variants, and non-UTF-8 files |
| `vault_analytics_findings` | Detailed findings for one analytics category (`frontmatter_missing`, `required_frontmatter_missing`, `broken_wikilinks`, `suspicious_tag_variants`, `encoding_issues`, `oversized_files`) |

## Prerequisites

- Python 3.12+
- [uv](https://docs.astral.sh/uv/) (recommended) or pip
- An Obsidian vault (any directory of markdown files)
- [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) (only needed for remote access)
- A domain managed by Cloudflare (only needed for remote access)

## Quick Start

### Local development

```bash
# Clone and enter the project
git clone https://github.com/jimprosser/obsidian-web-mcp.git
cd obsidian-web-mcp

# Generate the MCP bearer token
export VAULT_MCP_TOKEN=$(python -c "import secrets; print(secrets.token_hex(32))")

# Set the login the OAuth browser step requires. REQUIRED -- without a password
# the server fails closed and refuses to authorize any client.
export VAULT_OAUTH_USERNAME="you"
export VAULT_OAUTH_PASSWORD="$(python -c "import secrets; print(secrets.token_urlsafe(24))")"   # or a passphrase you'll remember

# Point at your vault
export VAULT_PATH="$HOME/Obsidian/MyVault"

# Run the server
uv run vault-mcp
```

The server starts on port 8420 by default and serves MCP over Streamable HTTP at `/` (the root path — MCP clients connect to the base URL directly). It binds to `127.0.0.1` -- reachable locally and through a Cloudflare Tunnel, but not exposed on your LAN. Set `VAULT_MCP_HOST=0.0.0.0` only if you deliberately want direct network exposure.

## Configuration

All configuration is via environment variables:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `VAULT_PATH` | Yes | `~/Obsidian/MyVault` | Absolute path to your Obsidian vault directory |
| `VAULT_MCP_TOKEN` | Yes¹ | (none) | 256-bit bearer token validated on every MCP request. ¹Not used (and not required) in [Cloudflare Access mode](#cloudflare-access-mode-opt-in). |
| `VAULT_OAUTH_PASSWORD` | **Yes**¹ | (none) | Password for the interactive login at `/oauth/authorize`. **If unset, the server refuses to authorize any client (fail-closed).** ¹Not used in [Cloudflare Access mode](#cloudflare-access-mode-opt-in), where the app's own OAuth is not served. |
| `VAULT_OAUTH_USERNAME` | No | `obsidian` | Username for the interactive login |
| `VAULT_MCP_HOST` | No | `127.0.0.1` | Bind address. Loopback by default; set `0.0.0.0` only for deliberate LAN exposure |
| `VAULT_MCP_PORT` | No | `8420` | Port the HTTP server listens on |
| `VAULT_MCP_PATH` | No | `/` | HTTP path the MCP transport mounts at. Default `/` keeps connector interop (#19) byte-identical. Set to a prefix like `/mcp` to host the server alongside other services on one hostname behind a reverse proxy that can't rewrite paths. **Validated at startup:** must be absolute and must not collide with an auth-exempt route (`/health`, `/oauth/*`, `/.well-known/*`), or the server refuses to start (fail-closed) rather than serve the vault on an unauthenticated path. |
| `VAULT_MCP_ALLOWED_HOSTS` | No | (none) | Comma-separated hostnames allowed through the MCP library's DNS-rebinding protection, **appended** to the loopback defaults (`127.0.0.1`, `localhost`, `[::1]`). Set this to your tunnel/proxy hostname (e.g. `vault-mcp.yourdomain.com`) for any remote deployment, otherwise requests carrying that `Host` are rejected. |
| `VAULT_MCP_FORWARDED_ALLOW_IPS` | No | `127.0.0.1` | Client IPs uvicorn trusts to set `X-Forwarded-*` headers. Loopback-only by default, because a trusted Cloudflare Tunnel / Caddy proxy connects over localhost. **Never set this to `*`** -- that lets any caller spoof the advertised OAuth origin via `X-Forwarded-Host`. Set to `::1` if your proxy connects over IPv6 loopback. |
| `VAULT_MCP_PUBLIC_URL` | No | (none) | Canonical public origin (e.g. `https://vault-mcp.yourdomain.com`) for every URL the server advertises -- the OAuth discovery metadata and the `WWW-Authenticate` challenge. When set it **pins** those URLs so a spoofed `Host` / `X-Forwarded-Host` header cannot redirect OAuth discovery to an attacker. When unset, the per-request base URL is used. Recommended for any reverse-proxy deployment. |
| `VAULT_OAUTH_CLIENT_ID` | No | `vault-mcp-client` | Client ID for the headless `client_credentials` grant |
| `VAULT_OAUTH_CLIENT_SECRET` | No | (none) | Only required for the headless `client_credentials` grant. The Claude/ChatGPT browser flow uses dynamic client registration and does **not** need this. |
| `VAULT_OAUTH_REDIRECT_URIS` | No | (none) | Comma-separated allowlist of redirect URIs for the static `VAULT_OAUTH_CLIENT_ID` when using the browser flow. Dynamically-registered clients (Claude/ChatGPT) carry their own; leave unset unless you connect a static client through `/oauth/authorize`. |
| `VAULT_MCP_CF_ACCESS_TEAM_DOMAIN` | No | (none) | Cloudflare team domain, e.g. `myteam.cloudflareaccess.com` (a bare `myteam` or a full URL is accepted). Set **together with** `VAULT_MCP_CF_ACCESS_AUD` to enable [Cloudflare Access mode](#cloudflare-access-mode-opt-in) (both-or-neither; if either is unset the mode is off). When on, the app's own OAuth routes are not served and `VAULT_MCP_TOKEN` / `VAULT_OAUTH_*` are unused — Cloudflare is the sole auth authority. **Validated at startup:** a malformed domain fails the server closed with a clear message. Requires the `cloudflare-access` extra (missing → fail closed at startup). |
| `VAULT_MCP_CF_ACCESS_AUD` | No | (none) | Cloudflare Access application **audience (AUD)** tag (from the application's *AUD tag* tab). The second half of Cloudflare Access mode; see `VAULT_MCP_CF_ACCESS_TEAM_DOMAIN` above. |
| `VAULT_DAILY_NOTES_FOLDER` | No | (none) | Folder for the daily-note tools; empty means the vault root |
| `VAULT_DAILY_NOTES_FORMAT` | No | `%Y-%m-%d` | `strftime` pattern for the daily-note filename |
| `VAULT_DAILY_NOTES_TEMPLATE` | No | (none) | `strftime` template prepended when a daily note is first created |
| `VAULT_MCP_HEARTBEAT_URL` | No | (none) | Optional push URL for an uptime monitor (Uptime Kuma, Healthchecks.io, ...). When set, a daemon thread GETs it on an interval. Must be `http(s)`; redirects are not followed and the URL is treated as a secret (never logged in full). Empty = disabled. |
| `VAULT_MCP_HEARTBEAT_INTERVAL` | No | `60` | Seconds between heartbeat pings. Must be a positive integer; a bad value fails closed at startup. Only used when `VAULT_MCP_HEARTBEAT_URL` is set. |
| `VAULT_AUDIT_LOG_PATH` | No | (none) | Append-only JSONL audit log of vault mutations. When set, every mutation appends one record; empty disables auditing. The raw bearer token is never written -- only its SHA-256 hash. Must resolve **outside** the vault and be writable; otherwise the server **fails closed** at startup. See [Audit logging](#audit-logging). |
| `VAULT_AUDIT_LOG_INCLUDE_READS` | No | `false` | Also record read/search operations (`1`/`true`/`yes`/`on`). Off by default; mutations are always logged once the audit log is enabled. |
| `VAULT_EXTRA_BINARY_MEDIA_TYPES_JSON` | No | (none) | Extra media types for `vault_write_binary` and signed uploads, as a JSON object mapping a media type to its extensions, e.g. `{"application/vnd.openxmlformats-officedocument.wordprocessingml.document": [".docx"]}`. Only adds to the built-in images and PDF, never replaces them. **Validated at startup:** malformed JSON, a value that is not a list, an extension without a leading dot, or a text extension the write tools own (`.md`, `.markdown`, `.canvas`, `.base`, `.txt`) or `.svg` stops the server with the variable's name. |
| `VAULT_UPLOAD_MAX_BYTES` | No | `100000000` | Largest file a signed upload URL can accept. Independent of the 10 MB `vault_write_binary` limit, because the body streams to disk instead of travelling base64-encoded through a tool argument. |
| `VAULT_UPLOAD_URL_SECRET` | No | _(none)_ | **Master switch for signed uploads.** HMAC key for upload URLs. With it unset there is no upload tool, no upload route and no bearer-exempt path; there is no fallback to `VAULT_MCP_TOKEN`. |
| `VAULT_UPLOAD_URL_TTL_SECONDS` | No | `900` | Default lifetime of an upload URL. |
| `VAULT_UPLOAD_URL_MAX_TTL_SECONDS` | No | `3600` | Upper bound for a requested lifetime. |
| `VAULT_UPLOAD_STAGING_DIR` | No | `~/.local/share/vault-mcp/uploads` | Where grants and in-flight bodies live, owner-only (0700). Must resolve outside the vault, or the server refuses to start. |
| `VAULT_SEMANTIC_SEARCH` | No | off | **Master switch for [semantic search](#semantic-search).** `1`/`true`/`yes`/`on` adds `vault_semantic_search`. Needs the `semantic` extra; without it the server refuses to start. Any value other than on or off (`0`/`false`/`no`/`off`) stops startup with the variable's name. |
| `VAULT_SEMANTIC_DB_PATH` | No | `~/.local/share/vault-mcp/embeddings.db` | The semantic-search index (SQLite), kept `0600`. Its parent directory is chmod-ed `0700`, so give it a directory of its own; the default is fine. Must resolve outside the vault, or the server refuses to start. Only used when `VAULT_SEMANTIC_SEARCH` is on. |
| `VAULT_DOWNLOAD_URL_SECRET` | No | _(none)_ | **Master switch for signed downloads.** HMAC key for download URLs. With it unset there is no download tool, no download route and no bearer-exempt read path; there is no fallback to `VAULT_UPLOAD_URL_SECRET` or `VAULT_MCP_TOKEN`. |
| `VAULT_DOWNLOAD_URL_TTL_SECONDS` | No | `300` | Default lifetime of a download URL. |
| `VAULT_DOWNLOAD_URL_MAX_TTL_SECONDS` | No | `3600` | Upper bound for a requested lifetime. |

With signed uploads enabled, the upload lifetimes, size cap and staging directory are validated at startup: a value that is not a positive integer, a maximum lifetime below the default lifetime, or a staging directory inside the vault stops the server with the variable's name. With signed downloads enabled, the two download lifetimes are validated by the same rules.

Generate secrets with: `python -c "import secrets; print(secrets.token_hex(32))"`

## OAuth clients and tokens

Each client that completes the OAuth flow gets its own access token, valid for one day, and a refresh token, valid for thirty days and replaced on every use. A refresh token that was already used is refused; the tokens issued since stay valid. A client can read and write the vault, like `VAULT_MCP_TOKEN`, unless you make it read-only (below). `VAULT_MCP_TOKEN` keeps working as before.

Clients and tokens live in `oauth_state.sqlite3`, next to `oauth_clients.json` (`~/.local/share/vault-mcp/` by default). Secrets and tokens are stored as hashes only. Whenever the store opens, its directory is tightened to `0700` and the database file to `0600`. Keep that directory outside the vault and do not share it with other applications; the server does not check either.

```bash
vault-mcp-oauth clients list
vault-mcp-oauth clients revoke <client-id>
vault-mcp-oauth clients access <client-id> read|write
```

All three print JSON and no secrets. A revoked client is refused by the running server on its next request, no restart needed. The client configured with `VAULT_OAUTH_CLIENT_ID` is listed once it has a token; its secret and redirect URIs stay in the environment, so the listing shows none.

**Read-only clients.** `clients access <client-id> read` limits a client to the tools that only read: every tool that changes the vault is refused with an error naming the reason, and nothing runs. That includes `vault_edit` and `vault_move` with `dry_run`, `vault_request_upload_url` (so the client gets no upload URL), and any extension tool whose name is not declared with `register_audit_operation(..., kind="read")`. `clients access <client-id> write` gives write back; `write` is the default for every client. A change takes effect on the client's next request, no restart needed. `VAULT_MCP_TOKEN` always has full access, so a client still holding it (see Upgrading) cannot be made read-only until that token is rotated. An upload URL issued before the change stays usable until it expires, as it does after a revocation. Extension HTTP routes, and content extractors invoked by reads, run with the server's privileges whatever the client's access: limiting them is the extension's job. `clients list` shows each client's `access`.

**Upgrading.** Whenever the store opens, it adds the clients from `oauth_clients.json` that it does not have yet. The file is only read, never changed or removed. From then on the database is the source of truth: editing a client in the JSON file has no effect, and a revoked client stays revoked. A client that connected before the upgrade holds `VAULT_MCP_TOKEN` itself, so revoking it takes effect only after that token is rotated.

**Going back.** An earlier version reads `oauth_clients.json`, which this version never writes. Clients registered since the upgrade have to register again, and per-client tokens stop working. The version before read-only clients refuses to open the store this one upgraded, rather than give a read-only client write access; to go back to it anyway, run `sqlite3 oauth_state.sqlite3 "PRAGMA user_version = 1"`, and every client can write again. Upgrading again restores each client's access level.

## Signed uploads

**Off by default.** The route answers without a bearer token, so it exists only once you set `VAULT_UPLOAD_URL_SECRET`. Upgrading the server does not turn it on.

`vault_write_binary` carries a file base64-encoded inside a tool argument, so the file travels through the model's context. A few megabytes is more than clients carry in practice. For those files:

1. The client calls `vault_request_upload_url(path, media_type, max_size_bytes)` and gets `upload_url`.
2. It sends the raw bytes: `curl -X POST -H "Content-Type: application/pdf" --data-binary @file.pdf "<upload_url>"`.

The URL is valid once, for the declared path, media type and size, until it expires. Multipart form uploads are refused; send the raw body. Set `VAULT_MCP_PUBLIC_URL` so the returned URL points at your public hostname. The signed URL is a credential while it lives: the access log shows the path with its query string redacted, and the server never logs the signature.

## Signed downloads

**Off by default.** The route answers without a bearer token, so it exists only once you set `VAULT_DOWNLOAD_URL_SECRET`. Upgrading the server, or turning on signed uploads, does not turn it on.

`vault_read` returns text: it refuses an image or a spreadsheet, and gives a PDF only as extracted text. For a client that can run curl or a script, this hands out the file itself:

1. The client calls `vault_request_download_url(path)` and gets `download_url` and `size`.
2. It fetches the bytes: `curl -fsS -o file.pdf "<download_url>"`.

The URL works for exactly the file it was issued for until it expires, and can be fetched again in that time; keep the lifetime short. If the file changes, moves or is replaced before a fetch opens it, the URL answers 409 or 404 and serves nothing; request a new one. A write into the file while it is being served is not detected. Set `VAULT_MCP_PUBLIC_URL` so the returned URL points at your public hostname. The signed URL is a credential while it lives: the server never logs the signature.

## Audit logging

Set `VAULT_AUDIT_LOG_PATH` to a file path to record every vault mutation as an append-only
JSON line. Auditing is **off by default**; with no path set there is no overhead. Reads and
searches are logged too when `VAULT_AUDIT_LOG_INCLUDE_READS` is on (off by default, since
reads are high-volume).

Each record carries: `timestamp` (UTC), `token_id_hash` (SHA-256 of the bearer token -- the
raw token is never written), `client_id` (the OAuth client id for a per-client token,
otherwise a best-effort User-Agent hint), `operation`,
`target_path`, `size_before`/`size_after`, `checksum_before`/`checksum_after` (SHA-256),
`request_id`, `operation_status`, and `error`. Example line:

```json
{"checksum_after":"9f86d0…","checksum_before":null,"client_id":"claude","error":null,"operation":"vault_write","operation_status":"success","request_id":"a1b2…","size_after":42,"size_before":null,"target_path":"notes/today.md","timestamp":"2026-06-14T18:30:00+00:00","token_id_hash":"5e88…"}
```

**Put the log outside the vault.** `VAULT_AUDIT_LOG_PATH` must resolve outside `VAULT_PATH`.
A log inside the vault would be just another file the vault tools can reach, so an
authenticated caller could overwrite it (`vault_write`) or move it (`vault_delete`) and
defeat the append-only premise. The server validates this at startup and **refuses to start
(fail-closed)** if the path is not writable or resolves inside the vault.

**Threat model — the log is best-effort at runtime, not tamper-evident.** A write failure
at runtime is logged to the server log but never alters the tool result (the audit trail
must not be able to break a write), so a record can be dropped silently; the server log is
the only signal. Batch mutations emit one record per file with that file's own status, so a
partial failure is never recorded as a whole-batch success. The unauthenticated `GET /health`
endpoint reports only `{"status": "ok", "audit": {"enabled": <bool>}}` — it deliberately does
not expose the log path or write counters (which would leak host filesystem layout and a
vault-activity side-channel to anonymous callers over the tunnel).

## Semantic search

**Off by default.** `vault_semantic_search` finds notes by meaning rather than by keyword: a query for "what should I feed my dog" finds a note about puppy kibble that uses none of those words. `vault_search` stays the tool for exact text.

Install the `semantic` extra and switch it on:

```bash
pip install -e ".[semantic]"     # or: uv sync --extra semantic
export VAULT_SEMANTIC_SEARCH=1
```

The extra brings in sentence-transformers and PyTorch, several hundred megabytes. With the switch on and the extra missing, the server refuses to start and names the install command. With the switch off, none of it is imported.

- **The model** is `all-MiniLM-L6-v2`, run locally in the server process: notes and queries never leave the machine. It is downloaded from Hugging Face on the first start and cached under `~/.cache/huggingface`. Once it is cached, `HF_HUB_OFFLINE=1` keeps the server from contacting the Hub at all.
- **The index** is built at startup, before the server starts serving. The first start embeds every note, which takes a while on a large vault; later starts embed only notes that changed. After that it follows the same file watcher as the frontmatter index, and a full reconcile every ten minutes catches anything the watcher missed. It reads notes through the same guard as `vault_read`: `.md` notes only, nothing in excluded or dot-directories, no symlinks, no hardlinks, nothing over 1 MB. Every result passes that guard again before it is returned.
- **The database** is SQLite at `VAULT_SEMANTIC_DB_PATH` (default `~/.local/share/vault-mcp/embeddings.db`). It holds a vector, the title and a short excerpt of every note, so the file is created `0600` and its parent directory is chmod-ed `0700` on every start. Give it a directory of its own, not your home directory or one other programs share. The default is fine: it is the server's own state directory, which the OAuth store keeps `0700` too. The path must resolve outside the vault, or the server refuses to start.
- **Results** carry each note's `path`, a similarity `score` (0-1), its `title` and an `excerpt`. `min_score` (default 0.3) and `path_prefix` narrow them; `max_results` is 10 by default, at most 20.
- **Audit.** A call is a read: it is recorded when `VAULT_AUDIT_LOG_INCLUDE_READS` is on, like `vault_search`. The query itself is not logged.

**Limitation: only the start of each note counts.** Each note is embedded whole, as one vector, and the model reads only roughly its first 256 tokens (a couple of hundred words, frontmatter included). A long note is found by what it opens with; text further down does not affect its ranking. Use `vault_search` for that.

## Connecting to Claude

The Claude desktop and mobile apps can connect to remote MCP servers via OAuth.

1. Start the server (locally or behind a tunnel)
2. Open Claude and go to **Settings > Integrations > Add Integration**
3. Enter your server URL (e.g. `https://vault-mcp.yourdomain.com`)
4. Claude registers automatically (dynamic client registration) and discovers the OAuth endpoints
5. Claude opens a browser window at the server's `/oauth/authorize`
6. **Sign in** with your `VAULT_OAUTH_USERNAME` / `VAULT_OAUTH_PASSWORD`; the server then issues the authorization and redirects back
7. Claude now has access to all nine vault tools -- on desktop and mobile

For local-only use (no tunnel), point Claude at `http://localhost:8420`.

## Remote Access with Cloudflare Tunnel

To make the server accessible from anywhere:

```bash
# Install cloudflared
brew install cloudflare/cloudflare/cloudflared

# Set your desired hostname and run the interactive setup
export VAULT_MCP_HOSTNAME="vault-mcp.yourdomain.com"
./scripts/setup-tunnel.sh
```

The script authenticates with Cloudflare, creates a tunnel, writes the config, and sets up the DNS record. You will need a domain managed by Cloudflare.

After setup, allow your tunnel hostname through the MCP library's DNS rebinding protection by setting `VAULT_MCP_ALLOWED_HOSTS` (comma-separated; appended to the loopback defaults, so no source edit is needed):

```bash
export VAULT_MCP_ALLOWED_HOSTS="vault-mcp.yourdomain.com"
```

## Production Deployment (macOS)

For always-on operation, use launchd to run both the MCP server and the Cloudflare Tunnel as persistent background services that start at login and restart on failure.

### 1. Edit the plist templates

```bash
cp scripts/launchd/com.example.vault-mcp.plist ~/Library/LaunchAgents/
cp scripts/launchd/com.example.cloudflared-vault.plist ~/Library/LaunchAgents/
```

Open each plist and replace the placeholder tokens:
- `REPLACE_WITH_UV_PATH` -- path to `uv` binary (run `which uv`)
- `REPLACE_WITH_PROJECT_PATH` -- absolute path to this project directory
- `REPLACE_WITH_VAULT_PATH` -- absolute path to your Obsidian vault
- `REPLACE_WITH_TOKEN` -- your `VAULT_MCP_TOKEN` value
- `REPLACE_WITH_OAUTH_USERNAME` -- the login username you want (e.g. your name)
- `REPLACE_WITH_OAUTH_PASSWORD` -- your `VAULT_OAUTH_PASSWORD` value (required; the server refuses to authorize without it)
- `REPLACE_WITH_HOME` -- your home directory (e.g. `/Users/yourname`)
- `REPLACE_WITH_CLOUDFLARED_PATH` -- path to `cloudflared` binary (run `which cloudflared`)

**Remote deployments (tunnel or VPS):** a launchd service does not inherit shell `export`s, so the `VAULT_MCP_ALLOWED_HOSTS` you set in the Tunnel section above must be added directly to the plist's `EnvironmentVariables` dict — otherwise DNS-rebinding protection rejects your public hostname. Add your hostname (and, recommended, pin the advertised origin):

```xml
<key>VAULT_MCP_ALLOWED_HOSTS</key>
<string>vault-mcp.yourdomain.com</string>
<key>VAULT_MCP_PUBLIC_URL</key>
<string>https://vault-mcp.yourdomain.com</string>
```

### 2. Load the services

```bash
launchctl load ~/Library/LaunchAgents/com.example.vault-mcp.plist
launchctl load ~/Library/LaunchAgents/com.example.cloudflared-vault.plist
```

Both services are configured with `RunAtLoad` (start at login) and `KeepAlive` (restart on failure). They will survive reboots.

### 3. Verify

```bash
# Check both services are running
launchctl list | grep vault

# Test the server responds
curl -s http://localhost:8420/.well-known/oauth-authorization-server

# Check logs
tail -f ~/Library/Logs/vault-mcp-error.log
```

## Obsidian Sync Compatibility

The server coexists with Obsidian Sync (or any file-based sync mechanism) without conflict. All writes use atomic file replacement (`write-to-temp-then-rename`), which means:

- Obsidian never sees a half-written file
- If Sync and the MCP server write to the same file simultaneously, the last write wins (standard filesystem semantics) but neither write is corrupted
- The frontmatter index watches for filesystem changes via `watchdog` and updates automatically when Sync brings in new files

## Development

### Running tests

```bash
uv run --extra dev pytest tests/ -v
```

(`pytest` lives in the optional `dev` extra, so the `--extra dev` flag is what installs and runs it.) Tests use temporary directories and never touch your real vault.

### Project structure

```
src/obsidian_vault_mcp/
    auth.py                 # Bearer token middleware (Starlette)
    config.py               # Environment variable configuration
    extensions.py           # Extension seam: base class for adding tools/routes/hooks
    frontmatter_index.py    # In-memory YAML frontmatter index with filesystem watcher
    models.py               # Pydantic input validation models
    oauth.py                # OAuth 2.0 authorization code flow with PKCE
    oauth_admin.py          # vault-mcp-oauth: list, revoke, set access of OAuth clients
    oauth_state.py          # SQLite store of OAuth clients and their tokens
    serialization.py        # JSON encoder for tool responses (dates, etc.)
    semantic/               # Optional semantic search (VAULT_SEMANTIC_SEARCH): embedding index + extension
    server.py               # FastMCP server setup, tool registration, entry point
    vault.py                # Core filesystem operations (path security, atomic writes)
    tools/
        manage.py           # list, move, delete tools
        read.py             # read, batch_read tools
        search.py           # full-text search, frontmatter search tools
        write.py            # write, batch_frontmatter_update tools
tests/
    conftest.py             # Shared fixtures (temp vault with sample files)
    test_auth.py            # Bearer middleware + WWW-Authenticate challenge tests
    test_config.py          # Environment-variable parsing tests
    test_frontmatter.py     # Frontmatter index and query tests
    test_issues_5_28.py     # Regression tests for date serialization + index rebuild
    test_oauth.py           # OAuth flow, PKCE, and auth-bypass regression tests
    test_tools.py           # Integration tests for tool functions
    test_vault.py           # Path resolution and file operation tests
scripts/
    setup-tunnel.sh         # Interactive Cloudflare Tunnel setup
    launchd/                # macOS launchd plist templates
```

### Extending the server

You can add your own tools, HTTP routes, and index hooks **without forking `server.py`**.
Subclass `extensions.Extension` (every hook is a no-op by default, so override only what
you need) and run the server with `serve([YourExtension()])` from your own entry point:

```python
from obsidian_vault_mcp.server import serve
from obsidian_vault_mcp.extensions import Extension
from obsidian_vault_mcp.write_events import register_write_listener


class MyExtension(Extension):
    def register_tools(self, mcp):
        # add @mcp.tool tools BEFORE the app/tool schema is built
        ...

    def before_indexes_start(self, frontmatter_index):
        # e.g. attach a change listener so no change is missed once the index starts
        frontmatter_index.add_change_listener(self._on_change)
        # ...or react to a mutation as an operation (see write-event seam below)
        register_write_listener(self._on_write)  # _on_write(operation, paths)

    def after_indexes_start(self, frontmatter_index):
        # e.g. start a periodic reconcile loop now that the index is live
        ...

    def register_routes(self, app):
        # add Starlette routes (bearer-protected like the rest of the surface)
        ...

    def shutdown(self):
        # released at process exit (registered via atexit)
        ...


def main():
    serve([MyExtension()])
```

The hooks run in the order above.

> **Trust model — read this.** Extensions are **fully-trusted, in-process code** that you
> choose to load. An extension runs with the server's full privileges: it can read the
> bearer token and OAuth secrets, read/write your vault, and mutate any route. This is
> **not a sandbox** — only load extensions you wrote or trust, like any dependency.

Two things worth knowing:

- **Extension routes are authenticated, with a footgun guard.** Routes are registered
  before the bearer-auth middleware, so they require the bearer token like every other
  route. As a guardrail against honest mistakes, `build_app()` **fails closed** if an
  extension adds a route that would cover an auth-exempt path (`/health`, `/oauth/*`,
  `/.well-known/*`, or the off-root `GET/HEAD /` probe) — including via a wildcard
  pattern — and rejects extension `Mount`s and `WebSocketRoute`s outright. This catches
  accidents; it is **not** a boundary against a hostile extension (which, running
  in-process, could bypass it anyway — see the trust model above).
- **The stock server is unaffected.** With no extensions, `serve()` behaves exactly like
  the previous `main()`; `FrontmatterIndex` change listeners and write listeners are a no-op
  with none registered.
- **Write listeners see mutations as operations.** Where `add_change_listener` is watcher-driven
  (`(abs_path, exists)`, `.md` only, can't tell a tool write from an external edit),
  `write_events.register_write_listener(cb)` fires `cb(operation, paths)` once per successful
  mutation from the core write tools — `operation` is `"created"`/`"updated"`/`"moved"`/`"deleted"`,
  a move passes `[source, destination]`, a batch passes only the paths it wrote. The publish
  side, `fire_write(operation, paths)`, is public so an extension that writes on its own path
  can join the same stream. Use it for a provenance-aware commit, an audit log, or a webhook;
  a listener's exception is logged and swallowed.
- **Write guards can veto a mutation before it lands.** A listener can only react; a guard
  runs first. Use it for a frontmatter schema check, a protected-path rule, or a secrets scan.
  `write_guards.register_write_guard(cb)` calls `cb(intent)` before anything touches disk.
  - *Where it runs.* In the shared write layer: `vault.write_file_atomic`,
    `write_bytes_atomic`, `write_file_from_path_atomic`, `move_path` and `delete_path`. Every
    write through them is guarded, whoever makes it: the MCP tools, a signed-upload commit, a
    move's link rewrites, and an extension or timer writing through those functions. Only a
    write that bypasses them needs `run_write_guards(WriteIntent(...))` called by hand, with
    a canonical path; after an approved `"created"` it should place the file create-only.
  - *What it sees.* `intent` is a frozen `WriteIntent` with `operation`
    (`"created"`/`"updated"`/`"moved"`/`"deleted"`), `path` (canonical: symlinks resolved;
    on a case-insensitive filesystem compare casefolded), `content` and `source` (where the
    before-state is when it isn't at `path`: a move's canonical source, or, for a link
    rewrite of a file that moves with the move, the file's current path). `content` is the full resulting text, or the bytes of a binary write,
    or a signed upload's staged file as a `Path`; for a move landing or leaving a `.md`, the
    source's text, or the source file's `Path` when it doesn't read as a note (a binary
    renamed to `.md`, say); `None` for a directory move, any other move and a delete. It is never text a content extractor produced.
  - *The state on disk.* When a guard runs nothing has changed, and the before-state is
    at `intent.source or intent.path`: the old content for `"updated"`, the file still in
    place for `"moved"`, nothing for `"created"`. A guard can read the old note there to
    tell a write that breaks it from one that repairs it, without keeping state of its own.
    It is a snapshot: another writer can change the file after the guard reads it and
    before the write lands, so a before/after rule decides on what it saw.
  - *Answering.* Return `None` to approve, a list of strings to approve with `warnings` in the
    tool's response, or raise `WriteRejected(payload)` to refuse: the tool returns its error
    shape with `"rejected": true` and the payload, writes nothing and fires no event. A guard
    **fails closed**: any other exception or return value refuses, and a coroutine function is
    refused at registration. It is a veto, not a transform; core always writes the content it
    computed.
  - *Moves and dry runs.* A move puts itself and every link rewrite it needs to the guards
    before it lands; if any is refused, nothing moves and the response lists the refused
    rewrites under `links.refused`. Dry runs (`vault_move`, `vault_edit`) consult the guards
    and report a refusal or warnings the way the real call would.
  - *Checking frontmatter.* Parse `content` with `frontmatter_index.parse_frontmatter(text)`,
    which parses exactly as the frontmatter index does and returns `None` where the index
    would drop the note. The write tools round-trip frontmatter with ruamel.yaml; a guard that
    parses with that can approve a note the index then leaves out.
  - *What it is not.* A guard is a policy check in trusted, in-process code, not a security
    boundary: anything that can register one can already write the vault. Keep guards free of
    side effects, since one can be consulted for a write that never happens (a dry run, a move
    refused over another file), and never log note content.
- **Content extractors fill the read side.** `content_extractors.register_content_extractor(cb)`
  lets an extension supply text for a file the host can't read itself, such as OCR for a
  scanned PDF or a screenshot. `cb(relative_path, path) -> str | None` receives the path the
  client asked for and the host-resolved absolute path (already resolved and checked by the
  host: containment and the hardlink refusal). A result that is not a string counts as a
  decline. When an extractor supplies the content, the read tools set `metadata.extracted`
  to `true`, so a caller can tell the text apart from the file's own bytes. It is consulted only by `vault_read` and `vault_batch_read`, and only for a
  file that is not valid UTF-8; the first string result wins, and exceptions are logged and
  swallowed. Every other tool calls `read_file` without `extract=True`, because `vault_edit`,
  `vault_append`, `vault_batch_frontmatter_update` and `vault_write(merge_frontmatter=True)`
  read in order to write back and would otherwise replace the binary with its extracted text.
  With nothing registered, reads are byte-identical to stock.
- **Extensions can widen the default search.** `content_extractors.register_search_pattern("*.ocr.txt")`,
  called from `register_tools`, adds a filename glob to what `vault_search` searches when the caller
  leaves `file_pattern` unset: notes plus the registered patterns. An explicit `file_pattern`, `*.md`
  included, is used exactly as given, and with nothing registered the search is unchanged. The typical
  use is an extractor that persists its text as a sidecar file, so that text is found by a plain search.
  Name matching stays on notes (`*.md`) unless the caller passes a pattern: a registered pattern names a
  derivative of a note or file, and matching it by name would return both for every name query.
- **Extension tools join the audit log.** The built-in tools run through
  `audit.run_audited(operation, func, **context)`, which records a mutation with before/after
  size and checksum, and a read only when `VAULT_AUDIT_LOG_INCLUDE_READS` is on. An extension
  tool gets the same treatment by declaring its name once, from `register_tools`:
  `audit.register_audit_operation("my_tool", kind="mutation")` (or `kind="read"`), then
  returning `run_audited("my_tool", work, path=path)`. Without the declaration the wrapper is a
  passthrough, because the log only covers operation names it knows. A built-in name cannot
  be re-registered, and registering a name twice with a different kind raises. `func` must
  be synchronous: the record is written when it returns, so a coroutine is refused with
  `TypeError` rather than logged before its work has run. The declaration also decides what a
  [read-only client](#oauth-clients-and-tokens) may call: only tools whose name is declared
  `kind="read"`; every other tool is refused to it, whether or not it uses `run_audited`.

#### Community extensions

Extensions built on the seam by other people. They are not maintained or reviewed here;
they run in-process with the server's full privileges, so read the code before you load one.
"Tested against" is the lowest server version the extension's own suite was run against.

| Extension | What it adds | Tested against |
|---|---|---|
| [obsidian-web-mcp-fts](https://github.com/sebastian-stadelmann/obsidian-web-mcp-fts) | `vault_fts_search`: ranked full-text search on SQLite FTS5 (BM25, stemming, further languages additive). Read-only, no routes; the index file must live outside the vault. | v0.3.0 |
| [obsidian-vault-mcp-ext](https://github.com/mleitnercom/obsidian-vault-mcp-ext) | Template rendering (`{{var}}`, not full Templater), hybrid semantic search (FAISS + BM25, optional `[semantic]` extra), recurring-task materialisation, URL and file import (SSRF-hardened, off by default), markdown encoding repair and directory soft-delete, OCR for screenshots and scanned PDFs through the content-extractor seam. | v0.3.0 |

## VPS Setup With Cloudflare Origin TLS + Caddy Reverse Proxy

This is an alternative to the Cloudflare Tunnel flow above. In this setup, the MCP server runs on a VPS, Cloudflare proxies a public hostname such as `your-mcp-server.dev`, Caddy terminates TLS with a Cloudflare Origin Certificate, and Caddy reverse-proxies requests to the local MCP server on `VAULT_MCP_PORT`. No Cloudflare Tunnel is required.

These steps assume Ubuntu 24.04 on the VPS. Expose only ports `80` and `443` publicly. Do not open `VAULT_MCP_PORT` to the internet.

### 1. Prepare the VPS

- Point `your-mcp-server.dev` at your VPS in Cloudflare DNS
- Turn on the Cloudflare proxy for that record (orange cloud)
- In the Cloudflare dashboard, set **SSL/TLS** mode to **Full (Strict)**

### 2. Install Caddy

```bash
sudo apt update
sudo apt install -y debian-keyring debian-archive-keyring curl

curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | \
  sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg

curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | \
  sudo tee /etc/apt/sources.list.d/caddy-stable.list

sudo apt update
sudo apt install -y caddy
caddy version
```

### 3. Create and install a Cloudflare Origin Certificate

Generate the certificate in the Cloudflare dashboard under **SSL/TLS > Origin Server > Create Certificate**.

```bash
sudo mkdir -p /etc/your-mcp-server/tls
sudo cp cert.pem key.pem /etc/your-mcp-server/tls/
sudo chmod 750 /etc/your-mcp-server/tls
sudo chmod 640 /etc/your-mcp-server/tls/cert.pem
sudo chmod 600 /etc/your-mcp-server/tls/key.pem
```

### 4. Configure Caddy

Edit `/etc/caddy/Caddyfile`:

```caddyfile
your-mcp-server.dev {
    tls /etc/your-mcp-server/tls/cert.pem /etc/your-mcp-server/tls/key.pem
    reverse_proxy localhost:8420
}

:80 {
    redir https://{host}{uri}
}
```

If you use a different local port, replace `8420` with the value you set for `VAULT_MCP_PORT`.

Apply the config and verify Caddy is healthy:

```bash
sudo systemctl restart caddy
sudo systemctl status caddy --no-pager
```

Live logs:

```bash
journalctl -u caddy -f
```

### 5. Allow the public hostname in the server

The MCP library enables DNS rebinding protection, so set `VAULT_MCP_ALLOWED_HOSTS` to your public hostname (comma-separated; appended to the loopback defaults — no need to edit the source):

```bash
export VAULT_MCP_ALLOWED_HOSTS="your-mcp-server.dev"
```

Caddy reverse-proxies from `localhost`, so the loopback-only `VAULT_MCP_FORWARDED_ALLOW_IPS` default already trusts its `X-Forwarded-*` headers — no change needed. As defense in depth, pin the origin the server advertises in OAuth discovery so a spoofed `X-Forwarded-Host` can never redirect it:

```bash
export VAULT_MCP_PUBLIC_URL="https://your-mcp-server.dev"
```

### 6. Start obsidian-web-mcp on the VPS

Use the same environment variables described in [Configuration](#configuration), then start the server on the local port Caddy proxies to:

```bash
export VAULT_MCP_PORT=8420
uv run vault-mcp
```

If you run the service under `systemd`, keep `VAULT_MCP_PORT` aligned with the `reverse_proxy` target in the Caddyfile.

### 7. Verify the deployment

From the VPS, confirm the local server is responding:

```bash
curl -s http://localhost:8420/.well-known/oauth-authorization-server
```

Then confirm the public HTTPS endpoint works through Cloudflare and Caddy:

```bash
curl -I https://your-mcp-server.dev
curl -s https://your-mcp-server.dev/.well-known/oauth-authorization-server
```

When you add the integration in Claude, use `https://your-mcp-server.dev` as the server URL.

## License

MIT -- see [LICENSE](LICENSE).
