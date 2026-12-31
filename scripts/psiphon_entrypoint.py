import json
import os
import sys

TEMPLATE = os.environ.get("PSIPHON_CONFIG_TEMPLATE", "/app/config/psiphon.config.json")
OUTPUT = os.environ.get("PSIPHON_CONFIG_OUTPUT", "/tmp/psiphon.config.json")
BINARY = os.environ.get("PSIPHON_BINARY", "/usr/local/bin/psiphon-tunnel-core")


def main():
    with open(TEMPLATE) as f:
        cfg = json.load(f)

    region = os.environ.get("EGRESS_REGION", "FI").strip().upper()
    if region:
        cfg["EgressRegion"] = region
    else:
        cfg.pop("EgressRegion", None)

    cfg["DataRootDirectory"] = os.environ.get("PSIPHON_DATA_DIR", "/data")
    cfg["LocalSocksProxyPort"] = int(os.environ.get("PSIPHON_SOCKS_PORT", "1083"))
    cfg["ListenInterface"] = os.environ.get("PSIPHON_LISTEN_INTERFACE", "any")
    cfg["UpstreamProxyUrl"] = os.environ.get("UPSTREAM_PROXY_URL", "socks5://openproxy:1081")
    cfg["DisableLocalHTTPProxy"] = True

    os.makedirs(cfg["DataRootDirectory"], exist_ok=True)
    with open(OUTPUT, "w") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")

    os.execvp(BINARY, [BINARY, "-config", OUTPUT, "-dataRootDirectory", cfg["DataRootDirectory"]])


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"psiphon entrypoint failed: {exc}", file=sys.stderr, flush=True)
        raise
