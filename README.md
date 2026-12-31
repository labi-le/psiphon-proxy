# psiphon-proxy

A Dockerized SOCKS5 helper that gives you an egress through Psiphon on networks where Psiphon cannot dial its servers directly.

The gateway supports selecting the egress region in the SOCKS5 URL via the username: `socks5h://FI@host:1081`, `socks5h://LT@host:1081`, and so on. Without a username it uses `EGRESS_REGION`. Each requested region is started lazily as a separate Psiphon process and reused for later connections.

It also maps the Cloudflare MASQUE hostnames (`consumer-masque.cloudflareclient.com` and `engage.cloudflareclient.com`) to their IP before forwarding to Psiphon, so it can be used as a `handshake-via` SOCKS5 helper for WARP/MASQUE clients.

## Architecture

```text
client -> proxy/gateway (SOCKS5 :1081; region from username, default EGRESS_REGION)
            -> per-region psiphon process (local SOCKS5, lazy started)
                 -> openproxy (SOCKS5 :1081, rotating non-RU proxy pool)
                      -> Psiphon servers on the Internet
```

Three containers share one Docker network:

| Service | Role |
|---|---|
| `proxy` | Public SOCKS5 gateway; parses `REGION@` username, maps MASQUE hostnames, supervises one Psiphon process per requested region |
| `openproxy` | SOCKS5 relay that dials through the current pool of verified non-RU proxies |
| `refresh` | Downloads Open Proxy List lists, validates candidates (Cloudflare trace + MASQUE edge TCP), atomically replaces the pool |

The public proxy port is the only published port. It binds `127.0.0.1` by default.

## Region in the URL

```bash
# default region from EGRESS_REGION
curl --socks5-hostname <proxy-host>:1081 https://www.cloudflare.com/cdn-cgi/trace

# explicit region (username only; password is ignored)
curl --proxy socks5h://FI@<proxy-host>:1081 https://www.cloudflare.com/cdn-cgi/trace
curl --proxy socks5h://LT@<proxy-host>:1081 https://www.cloudflare.com/cdn-cgi/trace
```

The username must be a two-letter region code (`^[A-Z]{2}$`). Invalid usernames are rejected during SOCKS5 authentication. A region that has no servers in the current Psiphon remote list (for example `EE` and `LV` at the time of writing) is rejected immediately once the gateway has cached `AvailableEgressRegions` (or after `REGION_START_TIMEOUT` if the list was not known yet). When starting a new region would exceed `MAX_REGIONS`, the least recently used region process is terminated and evicted.

In a `murmur` MASQUE outbound config, point the helper at the published SOCKS5 port with the region in the username:

```yaml
network: h3-l4proxy
handshake-via: socks5h://FI@<proxy-host>:1081
```

`murmur` already parses URL userinfo and sends SOCKS5 username/password authentication when a username is present.

## Why the extra layers?

- **Psiphon needs an upstream proxy on a filtered network.** Direct `meek`/`OSSH` dials from Russia to Psiphon servers fail; setting `UpstreamProxyUrl` lets Psiphon bootstrap through a working TCP proxy.
- **Region selection is explicit.** Without `EgressRegion`, Psiphon selects a small random subset of remote-list candidates (10 in testing), so Finland may never appear. With a region, it filters candidates to that region. `FI` (Finland) and `LT` (Lithuania) had servers; `EE` (Estonia) and `LV` (Latvia) had zero entries in the remote server list at the time of writing.
- **The initial `AvailableEgressRegions` notice can be empty.** It is emitted before the remote server list finishes downloading; use explicit `EGRESS_REGION` and inspect `ConnectedServerRegion` in logs.
- **MASQUE hostnames have no local A record.** Psiphon's SOCKS proxy returns error code 5 for `consumer-masque.cloudflareclient.com`; the gateway substitutes the Cloudflare edge address while preserving TLS SNI.

## Quick start

```bash
cp .env.example .env
# Set BIND_ADDR to the LAN address if other hosts should use it.
# EGRESS_REGION is the default when the URL has no region username.
docker compose up -d --build
docker compose logs -f refresh
```

The first refresh takes roughly a minute while candidates are tested; the gateway waits for the `refresh` healthcheck (`test -s /state/upstreams.txt`) before starting. When `refresh` logs `refreshed list with N working proxies`, test:

```bash
curl --proxy socks5h://FI@<proxy-host>:1081 https://www.cloudflare.com/cdn-cgi/trace
```

The first request for a cold region can take several seconds while its Psiphon process establishes the tunnel. Expected fields include a non-`RU` `loc=`. For a MASQUE/WARP path check:

```bash
curl -k -v --proxy socks5h://FI@<proxy-host>:1081 https://consumer-masque.cloudflareclient.com/
```

You should see TLS 1.3 `Server hello` and `Request CERT`, then `certificate required` with plain curl because curl has no WARP client certificate.

## Configuration

`.env`:

| Variable | Default | Meaning |
|---|---|---|
| `BIND_ADDR` | `127.0.0.1` | Host address for the published SOCKS5 port. Use a LAN address only where needed. |
| `SOCKS_PORT` | `1081` | Host port for the published SOCKS5 listener. |
| `EGRESS_REGION` | `FI` | Default Psiphon egress region when the SOCKS URL has no region username. Empty starts an unrestricted process for the default path. |
| `REGION_START_TIMEOUT` | `30` | Seconds a CONNECT waits for a newly started region tunnel. |
| `MAX_REGIONS` | `4` | Maximum number of lazy-started region processes kept running; starting another evicts the least recently used region process. |
| `REFRESH_INTERVAL` | `900` | Seconds between open-proxy pool refreshes. |
| `REFRESH_WORKERS` | `24` | Concurrency for proxy validation. |
| `CONNECT_TIMEOUT` | `1.5` | Per-upstream connect timeout in seconds for `openproxy`. |
| `MAX_ATTEMPTS` | `12` | Maximum upstreams tried per client connection. |
| `MASQUE_EDGE_IP` | `162.159.198.2` | Cloudflare MASQUE edge IP used for MASQUE hostname mapping. |
| `PSIPHON_VERSION` | `v2.0.44` | `psiphon-tunnel-core` release tag built into the image. |

## Logs

Each region writes its full Psiphon diagnostic log to `/data/regions/<region>/psiphon.log` inside the `psiphon_data` volume, while the gateway prints lifecycle events (`started Psiphon region=...`, `tunnel up`, `connected server region=...`, failures) to container logs.

## Security notes

- Do **not** expose the published SOCKS5 port to the Internet: it has no password protection (the username is a region selector, not a secret).
- Public open proxies are untrusted third-party relays. They transport the Psiphon connection and can disappear or misbehave at any time; validation and failover are best-effort.
- The refresh service fetches candidate lists from `roosterkid/openproxylist` and tests them against Cloudflare before using them.
- Only use this where using Psiphon and public proxies is lawful for you.

## Files

```text
Dockerfile                     Python runtime + psiphon-tunnel-core built from source
docker-compose.yml             Three-service stack
config/psiphon.config.json     Psiphon config template
scripts/gateway.py             SOCKS5 gateway, region auth, MASQUE mapping, Psiphon supervisor
scripts/openproxy_proxy.py     SOCKS5 relay with pool failover and hot reload
scripts/refresh_proxies.py     Proxy list fetcher/validator
```

## License

GPL-3.0. `psiphon-tunnel-core` is developed by Psiphon Labs and is also GPL-3.0.
