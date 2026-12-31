import json
import os
import re
import select
import socket
import subprocess
import threading
import time

LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "1081"))
DEFAULT_REGION = os.environ.get("EGRESS_REGION", "FI").strip().upper()
UPSTREAM_PROXY_URL = os.environ.get("UPSTREAM_PROXY_URL", "socks5://openproxy:1081")
PSIPHON_BINARY = os.environ.get("PSIPHON_BINARY", "/usr/local/bin/psiphon-tunnel-core")
CONFIG_TEMPLATE = os.environ.get("PSIPHON_CONFIG_TEMPLATE", "/app/config/psiphon.config.json")
DATA_ROOT = os.environ.get("PSIPHON_DATA_DIR", "/data")
START_TIMEOUT = float(os.environ.get("REGION_START_TIMEOUT", "30"))
MAX_REGIONS = max(1, int(os.environ.get("MAX_REGIONS", "4")))
EDGE_IP = os.environ.get("MASQUE_EDGE_IP", "162.159.198.2")
KNOWN_HOSTS = {
    "consumer-masque.cloudflareclient.com": EDGE_IP,
    "engage.cloudflareclient.com": EDGE_IP,
}
REGION_RE = re.compile(r"^[A-Z]{2}$")


def log(msg):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    print(f"[{stamp}] {msg}", flush=True)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf += chunk
    return buf


def child_socks_connect(port, host, dport, timeout):
    mapped = KNOWN_HOSTS.get(host.rstrip("."), host)
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if recv_exact(s, 2) != b"\x05\x00":
        s.close()
        raise RuntimeError("child socks auth failed")
    try:
        addr = b"\x01" + socket.inet_aton(mapped)
    except OSError:
        try:
            addr = b"\x04" + socket.inet_pton(socket.AF_INET6, mapped)
        except OSError:
            hb = mapped.encode()
            addr = b"\x03" + bytes([len(hb)]) + hb
    s.sendall(b"\x05\x01\x00" + addr + dport.to_bytes(2, "big"))
    r = recv_exact(s, 4)
    if r[1] != 0:
        s.close()
        raise RuntimeError(f"child socks connect status {r[1]}")
    atyp = r[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 3:
        n = recv_exact(s, 1)[0]
        recv_exact(s, n + 2)
    elif atyp == 4:
        recv_exact(s, 18)
    else:
        s.close()
        raise RuntimeError(f"child socks bad atyp {atyp}")
    s.settimeout(None)
    return s


def relay(a, b):
    sockets = [a, b]
    while sockets:
        readable, _, _ = select.select(sockets, [], [], 300)
        if not readable:
            break
        for s in readable:
            other = b if s is a else a
            try:
                data = s.recv(65536)
            except OSError:
                data = b""
            if not data:
                sockets.remove(s)
                try:
                    other.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            else:
                try:
                    other.sendall(data)
                except OSError:
                    sockets.clear()
                    break


class RegionInstance:
    def __init__(self, region, key, port, proc):
        self.region = region
        self.key = key
        self.port = port
        self.proc = proc
        self.ready = threading.Event()
        self.last_used = time.monotonic()


class RegionManager:
    def __init__(self):
        self.lock = threading.Lock()
        self.regions = {}
        self.ports = set()
        self.available_regions = self.load_available_regions()
        with open(CONFIG_TEMPLATE) as f:
            self.template = json.load(f)

    def cache_path(self):
        return os.path.join(DATA_ROOT, "available_regions.json")

    def load_available_regions(self):
        regions = []
        try:
            with open(self.cache_path()) as f:
                regions = json.load(f)
        except Exception:
            pass
        if not regions:
            regions_dir = os.path.join(DATA_ROOT, "regions")
            try:
                for key in sorted(os.listdir(regions_dir)):
                    path = os.path.join(regions_dir, key, "psiphon.log")
                    try:
                        with open(path, errors="replace") as f:
                            for line in f:
                                if '"AvailableEgressRegions"' not in line:
                                    continue
                                try:
                                    notice = json.loads(line)
                                except Exception:
                                    continue
                                found = (notice.get("data") or {}).get("regions") or []
                                if found:
                                    regions = found
                    except OSError:
                        continue
            except OSError:
                pass
        if regions:
            log(f"available egress regions: {','.join(sorted(set(regions)))}")
        return set(regions)

    def remember_available_regions(self, regions):
        value = set(regions)
        with self.lock:
            if value == self.available_regions:
                return False
            self.available_regions = value
        tmp = self.cache_path() + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(sorted(value), f)
                f.write("\n")
            os.replace(tmp, self.cache_path())
        except OSError as exc:
            log(f"failed to persist available regions: {exc}")
        return True

    def check_region_available(self, region):
        if not region:
            return
        with self.lock:
            available = set(self.available_regions)
        if available and region not in available:
            raise RuntimeError(
                f"region {region} is not in the Psiphon remote list "
                f"(available: {','.join(sorted(available))})"
            )

    def stop_region(self, key):
        with self.lock:
            inst = self.regions.pop(key, None)
            if inst is None:
                return
            inst.ready.clear()
        log(f"stopping Psiphon region={inst.region or 'default'} key={key}")
        try:
            inst.proc.terminate()
        except OSError:
            pass

    def region_dir(self, key):
        path = os.path.join(DATA_ROOT, "regions", key)
        os.makedirs(path, exist_ok=True)
        return path

    def allocate_port(self):
        port = 12000
        while port in self.ports:
            port += 1
        self.ports.add(port)
        return port

    def write_config(self, region, key, port):
        data_dir = self.region_dir(key)
        cfg = json.loads(json.dumps(self.template))
        if region:
            cfg["EgressRegion"] = region
        else:
            cfg.pop("EgressRegion", None)
        cfg["DataRootDirectory"] = data_dir
        cfg["LocalSocksProxyPort"] = port
        cfg["ListenInterface"] = "any"
        cfg["UpstreamProxyUrl"] = UPSTREAM_PROXY_URL
        cfg["DisableLocalHTTPProxy"] = True
        cfg_path = os.path.join(data_dir, "config.json")
        tmp = cfg_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cfg, f, indent=2)
            f.write("\n")
        os.replace(tmp, cfg_path)
        return cfg_path, data_dir

    def get_or_start(self, region):
        key = region or "default"
        with self.lock:
            inst = self.regions.get(key)
            if inst is not None and inst.proc.poll() is None:
                inst.last_used = time.monotonic()
                return inst
            if inst is not None:
                self.regions.pop(key, None)
                inst.ready.clear()
            alive = [i for i in self.regions.values() if i.proc.poll() is None]
            if len(alive) >= MAX_REGIONS:
                victim = min(alive, key=lambda i: (i.last_used, i.key))
                self.regions.pop(victim.key, None)
                victim.ready.clear()
                log(
                    f"evicting least recently used region={victim.region or 'default'} "
                    f"key={victim.key} (limit={MAX_REGIONS})"
                )
                try:
                    victim.proc.terminate()
                except OSError:
                    pass
            port = self.allocate_port()
            cfg_path, data_dir = self.write_config(region, key, port)
            log_path = os.path.join(data_dir, "psiphon.log")
            proc = subprocess.Popen(
                [PSIPHON_BINARY, "-config", cfg_path, "-dataRootDirectory", data_dir],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            inst = RegionInstance(region, key, port, proc)
            self.regions[key] = inst
        threading.Thread(target=self.read_child, args=(inst, log_path), daemon=True).start()
        log(f"started Psiphon region={region or 'default'} key={key} port={port} pid={proc.pid}")
        return inst

    def read_child(self, inst, log_path):
        try:
            with open(log_path, "a") as logf:
                for line in inst.proc.stdout:
                    logf.write(line)
                    logf.flush()
                    stripped = line.strip()
                    if not stripped.startswith("{"):
                        continue
                    try:
                        notice = json.loads(stripped)
                    except Exception:
                        continue
                    nt = notice.get("noticeType")
                    data = notice.get("data") or {}
                    if nt == "Tunnels":
                        count = data.get("count", 0)
                        if count > 0:
                            inst.ready.set()
                            log(f"[{inst.key}] tunnel up ({count})")
                        else:
                            inst.ready.clear()
                            log(f"[{inst.key}] tunnel down")
                    elif nt == "ConnectedServerRegion":
                        log(f"[{inst.key}] connected server region={data.get('serverRegion')}")
                    elif nt == "AvailableEgressRegions":
                        regions = data.get("regions") or []
                        if regions and self.remember_available_regions(regions):
                            log(f"[{inst.key}] available egress regions: {','.join(sorted(regions))}")
                    elif nt in ("Error", "Alert"):
                        log(f"[{inst.key}] {nt}: {data.get('message') or data}")
                    elif nt == "Warning":
                        msg = str(data.get("message", ""))
                        if "failed to fetch" in msg or "tactics" in msg:
                            log(f"[{inst.key}] Warning: {msg[:220]}")
        finally:
            try:
                rc = inst.proc.wait(timeout=2)
            except Exception:
                rc = None
            with self.lock:
                if self.regions.get(inst.key) is inst:
                    self.regions.pop(inst.key, None)
                self.ports.discard(inst.port)
            inst.ready.clear()
            log(f"[{inst.key}] Psiphon exited rc={rc}")

    def connect(self, region, host, port):
        deadline = time.monotonic() + START_TIMEOUT
        last_error = None
        key = region or "default"
        while True:
            try:
                self.check_region_available(region)
            except Exception:
                self.stop_region(key)
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                with self.lock:
                    current = self.regions.get(key)
                if current is not None and not current.ready.is_set():
                    self.stop_region(key)
                raise RuntimeError(f"region {region or 'default'} not ready: {last_error}")
            inst = self.get_or_start(region)
            if not inst.ready.wait(timeout=min(0.5, remaining)):
                if inst.proc.poll() is not None:
                    last_error = f"psiphon exited rc={inst.proc.returncode}"
                    self.stop_region(inst.key)
                    continue
                continue
            try:
                sock = child_socks_connect(inst.port, host, port, 5.0)
                inst.last_used = time.monotonic()
                return sock
            except Exception as exc:
                last_error = str(exc)
                if inst.proc.poll() is not None:
                    with self.lock:
                        if self.regions.get(inst.key) is inst:
                            self.regions.pop(inst.key, None)
                        self.ports.discard(inst.port)
                time.sleep(0.2)


manager = RegionManager()


def read_client_request(client):
    head = recv_exact(client, 2)
    if head[0] != 5:
        raise ValueError("not socks5")
    methods = recv_exact(client, head[1])
    if 2 in methods:
        client.sendall(b"\x05\x02")
        auth = recv_exact(client, 2)
        if auth[0] != 1:
            raise ValueError("bad auth version")
        username = recv_exact(client, auth[1]).decode(errors="replace")
        pwlen = recv_exact(client, 1)[0]
        if pwlen:
            recv_exact(client, pwlen)
        region = username.strip().upper()
        if region:
            if not REGION_RE.match(region):
                client.sendall(b"\x01\x01")
                raise ValueError(f"invalid region username {username!r}")
        else:
            region = DEFAULT_REGION
        client.sendall(b"\x01\x00")
    elif 0 in methods:
        client.sendall(b"\x05\x00")
        region = DEFAULT_REGION
    else:
        client.sendall(b"\x05\xff")
        raise ValueError("no supported auth method")
    req = recv_exact(client, 4)
    if req[0] != 5 or req[1] != 1:
        client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        raise ValueError("unsupported command")
    atyp = req[3]
    if atyp == 1:
        host = socket.inet_ntoa(recv_exact(client, 4))
    elif atyp == 3:
        n = recv_exact(client, 1)[0]
        host = recv_exact(client, n).decode()
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
    else:
        client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
        raise ValueError("bad atyp")
    port = int.from_bytes(recv_exact(client, 2), "big")
    return region, host, port


def handle(client, addr):
    upstream = None
    try:
        client.settimeout(10)
        region, host, port = read_client_request(client)
        t0 = time.monotonic()
        try:
            upstream = manager.connect(region, host, port)
        except Exception as exc:
            log(f"FAIL region={region or 'default'} {host}:{port} from {addr[0]}: {exc}")
            client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        client.settimeout(None)
        log(f"CONNECT region={region or 'default'} {host}:{port} ready in {time.monotonic()-t0:.2f}s")
        relay(client, upstream)
    except Exception:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT))
    srv.listen(128)
    log(f"listening on {LISTEN_HOST}:{LISTEN_PORT} default_region={DEFAULT_REGION or 'auto'}")
    while True:
        client, addr = srv.accept()
        threading.Thread(target=handle, args=(client, addr), daemon=True).start()


if __name__ == "__main__":
    main()
