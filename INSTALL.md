# Installation

Command Center is a single Node.js process with zero dependencies. You can run
it with Docker (recommended), Docker Compose, or bare Node.

- [Docker](#docker)
- [Docker Compose](#docker-compose)
- [Bare Node.js](#bare-nodejs)
- [Configuration](#configuration)
- [Reverse proxy & HTTPS](#reverse-proxy--https)
- [Adding providers](#adding-your-first-provider)
- [Troubleshooting](#troubleshooting)

## Docker

```bash
# Try the demo (synthetic data, no config)
docker run --rm -p 8888:8888 -e DEMO=1 ghcr.io/techfather-glitch/command-center:latest

# Run for real (persist settings + secrets to a named volume)
docker run -d --name command-center \
  -p 8888:8888 \
  -v cc-data:/app/data \
  -e TZ=America/New_York \
  ghcr.io/techfather-glitch/command-center:latest
```

Open <http://localhost:8888> and add your first provider in **Settings →
Providers**.

Images are multi-architecture (`linux/amd64` + `linux/arm64`), so the same tag
runs on x86 servers and ARM boards (Raspberry Pi 4/5, etc.) with no extra flags.

## Docker Compose

Use the root `docker-compose.yml`. It binds the published port to loopback unless
you set `CC_BIND_ADDRESS` explicitly, runs as UID/GID 1000 by default, drops
Linux capabilities, and keeps the root filesystem read-only. Only `./data` is
writable. Set `CC_IMAGE` to a version or digest for repeatable upgrades. The
implicit `latest` points to the existing published image, not this checkout.

On Linux, pre-create `./data` so the Docker daemon does not create a root-owned
directory. If upgrading from the old root container, grant the chosen
`CC_UID`/`CC_GID` ownership of the existing state directory and its files before
starting the new image. Preserve the original vault and key together. Do not
replace a missing or unreadable vault key to make startup succeed.

### Automatic updates (Watchtower)

Watchtower is disabled unless you explicitly enable the `auto-update` Compose
profile. Even with a label filter, its Docker socket is host-administrator
access. Prefer reviewed, pinned image updates if that trust is inappropriate.
If Watchtower was running under the old Compose file, stop that existing
service separately when opting out. Merely hiding a service behind a profile
does not terminate its previously created container.

## Bare Node.js

Use a supported Node.js release. This branch tests **Node.js 22 and 24** and uses Node 24 in Docker.

```bash
git clone https://github.com/techfather-glitch/command-center.git
cd command-center
BIND_HOST=127.0.0.1 node server.js
# or: DEMO=1 node server.js   for the synthetic demo
```

There is nothing to build and nothing to install.

## Configuration

All configuration is via environment variables. None are required.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8888` | Port to listen on. |
| `TZ` | system | Timezone for timestamps. |
| `DEMO` | off | `1` serves fully synthetic data — great for evaluating the UI. |
| `DASHBOARD_PASSWORD` | off | Require a sign-in session on every API call. |
| `DASHBOARD_PASSWORD_FILE` | off | Read the password from a file (Docker secrets). |
| `PUBLIC_URL` | — | Canonical external origin when behind a proxy, e.g. `https://cc.example.com`. |
| `TRUST_PROXY` | `0` | Enable only behind a proxy that overwrites forwarding headers and prevents direct origin access. Set `PUBLIC_URL` to the browser origin. |
| `BIND_HOST` | `0.0.0.0` | Bare Node listener address. Use `127.0.0.1` when serving through a host-local proxy. |
| `CC_BIND_ADDRESS` | `127.0.0.1` | Compose host publish address. |
| `FETCH_MISSING_ICONS` | off | Opt in to fetching missing icons from jsDelivr. Bundled icons and local fallbacks work without it. |
| `ALLOW_INSECURE_LAN_TLS` | off | Compatibility mode for private literals and LAN-like names. It does not authenticate those peers. |
| `ALLOW_INSECURE_TLS` | off | Global certificate bypass, including public peers. Prefer `NODE_EXTRA_CA_CERTS` with a trusted CA bundle. |
| `DASHBOARD_SECRET_KEY` / `_FILE` | auto | 32-byte key for the secret vault. Auto-generated and persisted if unset. |

Persisted state (settings, the encrypted vault, the audit log, the icon cache)
lives next to `server.js` — mount `/app/data` (or the app directory) to keep it
across restarts.

With built-in sign-in enabled, upgrading invalidates older sessions once. Enable
built-in sign-in before using the plaintext **Full backup** export. Redacted
config export is unchanged. Protected HTML/settings are not available offline.
Malformed or mismatched vault keys stop startup instead of converting protected
service to an open dashboard. If your old install used the deterministic
fallback, recover and migrate it offline using the old environment before
starting this build. Do not reset credentials as a recovery shortcut.

## Reverse proxy & HTTPS

Command Center speaks plain HTTP internally and expects TLS to be terminated by
a reverse proxy. It detects the external scheme from forwarded headers and
upgrades its session cookie to `Secure` automatically. **You never need to
expose it over plain HTTP.**

Copy-paste examples live in [`examples/reverse-proxy/`](examples/reverse-proxy):

- **Caddy** — automatic HTTPS, two lines.
- **Traefik** — labels for a Compose stack.
- **nginx** — a `server` block with the right forwarded headers.

Minimal Caddy:

```caddy
cc.example.com {
    reverse_proxy localhost:8888
}
```

Then set `PUBLIC_URL=https://cc.example.com` on the container.

## Adding your first provider

1. Open **Settings → Providers**.
2. Click **+ Add provider** and pick your service (or let auto-discovery
   pre-fill it).
3. Enter the URL and API key, click **Test**, then **Enable**.
4. The relevant concept page (Media, Networking, …) fills itself in with live
   data. Secrets are stored encrypted and never shown again.

Some providers have their own flow — e.g. **Dropped Needle** offers *Sign in
with Plex*, **qBittorrent** logs in with username/password. The card guides you.

## Troubleshooting

**The dashboard is empty / "no providers connected."**
That's expected on a fresh install — Command Center never invents data. Add a
provider in Settings, or start with `DEMO=1` to explore the UI first.

**A provider shows "unreachable" or an auth error.**
The card surfaces the real error message. Check the URL is reachable *from the
container* (not just from your laptop) and that the key is valid. Use the
**Test** button for an immediate check.

**Behind a proxy, links or cookies use `http://` or the wrong host.**
Set `PUBLIC_URL` to your external origin and make sure your proxy forwards
`X-Forwarded-Proto` and `X-Forwarded-Host` (or `Forwarded`).

**A self-signed LAN endpoint (UniFi, TrueNAS) fails TLS verification.**
These providers commonly use self-signed certs on the LAN; Command Center
tolerates that for the providers that need it. This is documented in the
security posture and revisited before any WAN exposure.

**Realtime badge says "polling" instead of "Live."**
Your proxy may be buffering Server-Sent Events. Disable proxy buffering for the
`/api/stream` path (the examples do this).
