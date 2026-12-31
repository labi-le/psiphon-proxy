# psiphon-proxy

A Dockerized SOCKS5 helper that gives you an egress through Psiphon on networks where Psiphon cannot dial its servers directly.

It also maps the Cloudflare MASQUE hostnames (`consumer-masque.cloudflareclient.com` and `engage.cloudflareclient.com`) to their IP before forwarding to Psiphon, so it can be used as a `handshake-via` SOCKS5 helper for WARP/MASQUE clients.

## Architecture

```text
client -> proxy (SOCKS5 :1081)
            -> psiphon (SOCKS5 :1083, selected EgressRegion)
                 -> openproxy (SOCKS5 :1081, rotating non-RU proxy pool)
                      -> Psiphon servers on the Internet
```

Four containers share one Docker network:

| Service | Role |
|---|---|
| `proxy` | Public SOCKS5 listener; maps known MASQUE hostnames to the Cloudflare edge IP |
| `psiphon` | Runs `psiphon-tunnel-core` with `UpstreamProxyUrl` pointing at `openproxy` |
| `openproxy` | SOCKS5 relay that dials through the current pool of verified non-RU proxies |
| `refresh` | Downloads Open Proxy List lists, validates candidates (Cloudflare trace + MASQUE edge TCP), atomically replaces the pool |

The public proxy port is the only published port. It binds `127.0.0.1` by default.

## Why the extra layers?

- **Psiphon needs an upstream proxy on a filtered network.** Direct `meek`/`OSSH` dials from Russia to Psiphon servers fail; setting `UpstreamProxyUrl` lets Psiphon bootstrap through a working TCP proxy.
- **Region is not random if you set it.** Without `EgressRegion`, Psiphon selects a small random subset of remote-list candidates (10 in testing), so Finland may never appear. With `EgressRegion=FI` it filters candidates to Finland and connects. `LT` (Lithuania) also has servers. `EE` (Estonia) and `LV` (Latvia) had zero entries in the remote server list at the time of writing, so they cannot be selected.
- **The initial `AvailableEgressRegions` notice can be empty.** It is emitted before the remote server list finishes downloading; use explicit `EGRESS_REGION` and inspect `ConnectedServerRegion` in logs.
- **MASQUE hostnames have no local A record.** Psiphon's SOCKS proxy returns error code 5 for `consumer-masque.cloudflareclient.com`; the `proxy` shim substitutes the Cloudflare edge address while preserving TLS SNI.

## Quick start

```bash
cp .env.example .env
# Set BIND_ADDR to the LAN address if other hosts should use it.
# EGRESS_REGION=FI or LT (or empty for Psiphon's default selection).
docker compose up -d --build
docker compose logs -f refresh
```

The first refresh takes roughly a minute while candidates are tested. When it logs `refreshed list with N working proxies` and `psiphon` logs `ConnectedServerRegion` + `Tunnels {"count":1}`, test:

```bash
curl --socks5-hostname <proxy-host>:1081 https://www.cloudflare.com/cdn-cgi/trace
```

Expected fields include a non-`RU` `loc=`. For a MASQUE/WARP path check:

```bash
curl -k -v --socks5-hostname <proxy-host>:1081 https://consumer-masque.cloudflareclient.com/
```

You should see TLS 1.3 `Server hello` and `Request CERT`, then `certificate required` with plain curl because curl has no WARP client certificate.

In a `murmur` MASQUE outbound config, point the helper at the published SOCKS5 port:

```yaml
network: h3-l4proxy
handshake-via: socks5://<proxy-host>:1081
```

## Configuration

`.env`:

| Variable | Default | Meaning |
|---|---|---|
| `BIND_ADDR` | `127.0.0.1` | Host address for the published SOCKS5 port. Use a LAN address only where needed. |
| `SOCKS_PORT` | `1081` | Host port for the published SOCKS5 listener. |
| `EGRESS_REGION` | `FI` | Psiphon egress region (2-letter code). Empty means Psiphon's default candidate selection. |
| `REFRESH_INTERVAL` | `900` | Seconds between open-proxy pool refreshes. |

Extra environment variables accepted by the services:

- `MASQUE_EDGE_IP` — Cloudflare MASQUE edge IP used for MASQUE hostname mapping (has a built-in default).
- `CONNECT_TIMEOUT`, `MAX_ATTEMPTS` — `openproxy` failover settings.
- `REFRESH_WORKERS` — concurrency for proxy validation.
- `PSIPHON_VERSION` — Docker build arg; defaults to `v2.0.44` of `Psiphon-Labs/psiphon-tunnel-core`.

## Security notes

- Do **not** expose the published SOCKS5 port to the Internet: it has no authentication.
- Public open proxies are untrusted third-party relays. They transport the Psiphon connection and can disappear or misbehave at any time; validation and failover are best-effort.
- The refresh service fetches candidate lists from `roosterkid/openproxylist` and tests them against Cloudflare before using them.
- Only use this where using Psiphon and public proxies is lawful for you.

## Files

```text
Dockerfile                     Python runtime + psiphon-tunnel-core built from source
docker-compose.yml             Four-service stack
config/psiphon.config.json     Psiphon config template
scripts/openproxy_proxy.py     SOCKS5 relay with pool failover and hot reload
scripts/refresh_proxies.py     Proxy list fetcher/validator
scripts/socks_map.py           SOCKS5 MASQUE hostname mapping shim
scripts/psiphon_entrypoint.py  Renders runtime config and starts Psiphon
```

## License

GPL-3.0. `psiphon-tunnel-core` is developed by Psiphon Labs and is also GPL-3.0.
