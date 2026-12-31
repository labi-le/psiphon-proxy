import os
import select
import socket
import threading
import time

UPSTREAMS_FILE = os.environ.get("UPSTREAMS_FILE", "/state/upstreams.txt")
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "1081"))
CONNECT_TIMEOUT = float(os.environ.get("CONNECT_TIMEOUT", "1.5"))
MAX_ATTEMPTS = int(os.environ.get("MAX_ATTEMPTS", "12"))
KNOWN_HOSTS = {
    "consumer-masque.cloudflareclient.com": os.environ.get("MASQUE_EDGE_IP", "162.159.198.2"),
    "engage.cloudflareclient.com": os.environ.get("MASQUE_EDGE_IP", "162.159.198.2"),
}

lock = threading.Lock()
upstreams = []
stats = {}
last_mtime = [0.0]


def log(msg):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    print(f"[{stamp}] {msg}", flush=True)


def load_upstreams():
    rows = []
    try:
        mtime = os.path.getmtime(UPSTREAMS_FILE)
        with open(UPSTREAMS_FILE) as f:
            for line in f:
                parts = line.strip().split("\t")
                if len(parts) < 8:
                    continue
                scheme, host, port, cc, loc, egress_ip, colo, latency = parts[:8]
                if loc == "RU":
                    continue
                try:
                    port = int(port)
                    latency = float(latency)
                except ValueError:
                    continue
                rows.append({
                    "scheme": scheme,
                    "host": host,
                    "port": port,
                    "cc": cc,
                    "loc": loc,
                    "egress_ip": egress_ip,
                    "colo": colo,
                    "latency": latency,
                })
    except OSError as exc:
        log(f"upstream list unavailable: {exc}")
        return
    if not rows:
        log("upstream list is empty; keeping current list")
        return
    with lock:
        upstreams.clear()
        upstreams.extend(sorted(rows, key=lambda r: r["latency"]))
        for r in upstreams:
            stats.setdefault((r["scheme"], r["host"], r["port"]), {"ok": 0, "fail": 0})
        last_mtime[0] = mtime
    log(f"loaded {len(upstreams)} non-RU upstreams")


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf += chunk
    return buf


def connect_http(up, host, port, timeout):
    s = socket.create_connection((up["host"], up["port"]), timeout=timeout)
    s.settimeout(timeout)
    req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: keep-alive\r\n\r\n".encode()
    s.sendall(req)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 4096:
        chunk = s.recv(4096 - len(data))
        if not chunk:
            break
        data += chunk
    status = data.split(b"\r\n", 1)[0]
    if b" 200 " not in status and not status.endswith(b" 200"):
        s.close()
        raise RuntimeError(f"http status {status[:60]!r}")
    s.settimeout(None)
    return s


def resolve_ipv4(host):
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    alias = KNOWN_HOSTS.get(host.rstrip("."))
    if alias:
        return alias
    return socket.gethostbyname(host)


def connect_socks4(up, target, port, timeout):
    s = socket.create_connection((up["host"], up["port"]), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x04\x01" + port.to_bytes(2, "big") + socket.inet_aton(target) + b"\x00")
    r = recv_exact(s, 8)
    if r[1] != 0x5A:
        s.close()
        raise RuntimeError(f"socks4 status {r[1]}")
    s.settimeout(None)
    return s


def connect_socks5(up, host, port, timeout):
    s = socket.create_connection((up["host"], up["port"]), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if recv_exact(s, 2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks5 auth")
    try:
        addr = socket.inet_aton(host)
        req = b"\x05\x01\x00\x01" + addr
    except OSError:
        hb = host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb
    s.sendall(req + port.to_bytes(2, "big"))
    r = recv_exact(s, 4)
    if r[1] != 0:
        s.close()
        raise RuntimeError(f"socks5 status {r[1]}")
    atyp = r[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 3:
        n = recv_exact(s, 1)[0]
        recv_exact(s, n + 2)
    elif atyp == 4:
        recv_exact(s, 18)
    s.settimeout(None)
    return s


def connect_upstream(up, host, port, timeout):
    if up["scheme"] == "HTTPS":
        return connect_http(up, host, port, timeout)
    if up["scheme"] == "SOCKS4":
        return connect_socks4(up, resolve_ipv4(host), port, timeout)
    if up["scheme"] == "SOCKS5":
        return connect_socks5(up, host, port, timeout)
    raise RuntimeError(f"unsupported scheme {up['scheme']}")


def pick_upstreams():
    try:
        mt = os.path.getmtime(UPSTREAMS_FILE)
        if mt != last_mtime[0]:
            load_upstreams()
    except OSError:
        pass
    with lock:
        ordered = sorted(
            upstreams,
            key=lambda r: (stats[(r["scheme"], r["host"], r["port"])]["fail"],
                           r["latency"]),
        )
        return ordered[:MAX_ATTEMPTS]


def record(up, ok):
    key = (up["scheme"], up["host"], up["port"])
    with lock:
        if ok:
            stats[key]["ok"] += 1
            stats[key]["fail"] = 0
        else:
            stats[key]["fail"] += 1


def dial_target(host, port):
    errors = []
    for up in pick_upstreams():
        t0 = time.monotonic()
        try:
            conn = connect_upstream(up, host, port, CONNECT_TIMEOUT)
            record(up, True)
            log(f"via {up['scheme']} {up['host']}:{up['port']} loc={up['loc']} "
                f"-> {host}:{port} in {time.monotonic()-t0:.2f}s")
            return conn, up
        except Exception as exc:
            record(up, False)
            errors.append(f"{up['scheme']} {up['host']}:{up['port']}: {exc}")
    raise RuntimeError("all upstreams failed: " + "; ".join(errors[-3:]))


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


def handle_client(client, addr):
    upstream = None
    try:
        client.settimeout(10)
        head = recv_exact(client, 2)
        if head[0] != 5:
            return
        methods = recv_exact(client, head[1])
        if 0 not in methods:
            client.sendall(b"\x05\xff")
            return
        client.sendall(b"\x05\x00")
        req = recv_exact(client, 4)
        if req[0] != 5 or req[1] != 1:
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        atyp = req[3]
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif atyp == 3:
            n = recv_exact(client, 1)[0]
            host = recv_exact(client, n).decode()
        elif atyp == 4:
            raw = recv_exact(client, 16)
            host = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = int.from_bytes(recv_exact(client, 2), "big")
        try:
            upstream, up = dial_target(host, port)
        except Exception as exc:
            log(f"FAIL {host}:{port} from {addr[0]}: {exc}")
            client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        client.settimeout(None)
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
    load_upstreams()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT))
    srv.listen(128)
    log(f"listening on {LISTEN_HOST}:{LISTEN_PORT}")
    while True:
        client, addr = srv.accept()
        threading.Thread(target=handle_client, args=(client, addr), daemon=True).start()


if __name__ == "__main__":
    main()
