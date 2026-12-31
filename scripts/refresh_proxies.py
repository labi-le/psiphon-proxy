import concurrent.futures
import os
import re
import socket
import ssl
import time
import urllib.request

LISTS = [
    ("HTTPS", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS.txt"),
    ("SOCKS5", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5.txt"),
    ("SOCKS4", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4.txt"),
]
OUT = os.environ.get("UPSTREAMS_FILE", "/state/upstreams.txt")
REFRESH_INTERVAL = int(os.environ.get("REFRESH_INTERVAL", "900"))
WORKERS = int(os.environ.get("REFRESH_WORKERS", "24"))
TARGET_TRACE = "www.cloudflare.com"
TARGET_EDGE = os.environ.get("MASQUE_EDGE_IP", "162.159.198.2")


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


def recv_until(sock, marker=b"\r\n\r\n", limit=4096):
    data = b""
    while marker not in data and len(data) < limit:
        chunk = sock.recv(limit - len(data))
        if not chunk:
            break
        data += chunk
    return data


def connect_http(ip, port, host, dport, timeout):
    s = socket.create_connection((ip, port), timeout=timeout)
    s.settimeout(timeout)
    req = f"CONNECT {host}:{dport} HTTP/1.1\r\nHost: {host}:{dport}\r\n\r\n".encode()
    s.sendall(req)
    resp = recv_until(s)
    if b" 200 " not in resp.split(b"\r\n", 1)[0]:
        s.close()
        raise RuntimeError("http connect")
    return s


def connect_socks5(ip, port, host, dport, timeout):
    s = socket.create_connection((ip, port), timeout=timeout)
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
    s.sendall(req + dport.to_bytes(2, "big"))
    r = recv_exact(s, 4)
    if r[1] != 0:
        s.close()
        raise RuntimeError("socks5 connect")
    atyp = r[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 3:
        n = recv_exact(s, 1)[0]
        recv_exact(s, n + 2)
    elif atyp == 4:
        recv_exact(s, 18)
    return s


def connect_socks4(ip, port, target_ip, dport, timeout):
    s = socket.create_connection((ip, port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x04\x01" + dport.to_bytes(2, "big") + socket.inet_aton(target_ip) + b"\x00")
    r = recv_exact(s, 8)
    if r[1] != 0x5A:
        s.close()
        raise RuntimeError("socks4 connect")
    return s


def connect(kind, ip, port, host, dport, timeout):
    if kind == "HTTPS":
        return connect_http(ip, port, host, dport, timeout)
    if kind == "SOCKS5":
        return connect_socks5(ip, port, host, dport, timeout)
    if host == TARGET_TRACE:
        target = socket.gethostbyname(host)
    else:
        target = host
    return connect_socks4(ip, port, target, dport, timeout)


def test_one(entry):
    kind, ip, port, cc = entry
    t0 = time.monotonic()
    try:
        s = connect(kind, ip, port, TARGET_TRACE, 443, 6)
        ctx = ssl.create_default_context()
        ss = ctx.wrap_socket(s, server_hostname=TARGET_TRACE)
        ss.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\n\r\n")
        data = b""
        while len(data) < 8192:
            chunk = ss.recv(4096)
            if not chunk:
                break
            data += chunk
        ss.close()
        text = data.decode(errors="replace")
        loc = re.search(r'^loc=(\S+)', text, re.M)
        ipm = re.search(r'^ip=(\S+)', text, re.M)
        colo = re.search(r'^colo=(\S+)', text, re.M)
        loc = loc.group(1) if loc else "?"
        if loc == "RU":
            raise RuntimeError("loc=RU")
        s2 = connect(kind, ip, port, TARGET_EDGE, 443, 6)
        s2.close()
        lat = round(time.monotonic() - t0, 2)
        return (kind, ip, port, cc, loc, ipm.group(1) if ipm else "?", colo.group(1) if colo else "?", lat)
    except Exception:
        return None


def fetch_entries():
    entries = []
    for kind, url in LISTS:
        with urllib.request.urlopen(url, timeout=20) as resp:
            text = resp.read().decode(errors="replace")
        for line in text.splitlines():
            m = re.search(r'(\d+\.\d+\.\d+\.\d+):(\d+)\s+\d+ms\s+([A-Z]{2})\b', line)
            if m and m.group(3) != "RU":
                entries.append((kind, m.group(1), int(m.group(2)), m.group(3)))
    return entries


def run_once():
    entries = fetch_entries()
    log(f"testing {len(entries)} non-RU proxies")
    res = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for r in ex.map(test_one, entries):
            if r:
                res.append(r)
    if len(res) < 5:
        log(f"only {len(res)} working proxies; keeping previous list")
        return
    os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
    tmp = f"{OUT}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        for r in sorted(res, key=lambda x: x[-1]):
            f.write("\t".join(map(str, r)) + "\n")
    os.replace(tmp, OUT)
    log(f"refreshed list with {len(res)} working proxies")


def main():
    while True:
        try:
            run_once()
        except Exception as exc:
            log(f"refresh failed: {exc}")
        time.sleep(REFRESH_INTERVAL)


if __name__ == "__main__":
    main()
