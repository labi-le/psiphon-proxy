import os
import select
import socket
import threading
import time

LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "1081"))
UPSTREAM_HOST = os.environ.get("UPSTREAM_HOST", "psiphon")
UPSTREAM_PORT = int(os.environ.get("UPSTREAM_PORT", "1083"))
EDGE_IP = os.environ.get("MASQUE_EDGE_IP", "162.159.198.2")
KNOWN_HOSTS = {
    "consumer-masque.cloudflareclient.com": EDGE_IP,
    "engage.cloudflareclient.com": EDGE_IP,
}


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


def parse_request(sock):
    head = recv_exact(sock, 2)
    if head[0] != 5:
        raise ValueError("not socks5")
    methods = recv_exact(sock, head[1])
    if 0 not in methods:
        sock.sendall(b"\x05\xff")
        raise ValueError("no auth method")
    sock.sendall(b"\x05\x00")
    req = recv_exact(sock, 4)
    if req[0] != 5 or req[1] != 1:
        sock.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        raise ValueError("unsupported command")
    atyp = req[3]
    if atyp == 1:
        host = socket.inet_ntoa(recv_exact(sock, 4))
        raw = bytes([1]) + socket.inet_aton(host)
    elif atyp == 3:
        n = recv_exact(sock, 1)[0]
        host = recv_exact(sock, n).decode()
        raw = bytes([3, n]) + host.encode()
    elif atyp == 4:
        data = recv_exact(sock, 16)
        host = socket.inet_ntop(socket.AF_INET6, data)
        raw = bytes([4]) + data
    else:
        sock.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
        raise ValueError("bad atyp")
    port = int.from_bytes(recv_exact(sock, 2), "big")
    return host, port, raw


def connect_psiphon(host, port, raw):
    s = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=8)
    s.settimeout(8)
    s.sendall(b"\x05\x01\x00")
    if recv_exact(s, 2) != b"\x05\x00":
        s.close()
        raise RuntimeError("upstream auth")
    mapped = KNOWN_HOSTS.get(host.rstrip("."))
    if mapped:
        req_host = bytes([1]) + socket.inet_aton(mapped)
    else:
        req_host = raw
    s.sendall(b"\x05\x01\x00" + req_host + port.to_bytes(2, "big"))
    r = recv_exact(s, 4)
    if r[1] != 0:
        s.close()
        raise RuntimeError(f"upstream status {r[1]}")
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


def handle(client, addr):
    upstream = None
    try:
        client.settimeout(10)
        host, port, raw = parse_request(client)
        try:
            upstream = connect_psiphon(host, port, raw)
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
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT))
    srv.listen(128)
    log(f"listening on {LISTEN_HOST}:{LISTEN_PORT} -> socks5://{UPSTREAM_HOST}:{UPSTREAM_PORT}")
    while True:
        client, addr = srv.accept()
        threading.Thread(target=handle, args=(client, addr), daemon=True).start()


if __name__ == "__main__":
    main()
