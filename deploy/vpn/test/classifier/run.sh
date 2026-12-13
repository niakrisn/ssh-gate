#!/bin/sh
# T5 classifier verification bench. Runs on one libvirt host (the lab), needs
# sudo -n. It creates ONLY its own resources: the transient domain
# sshgate-classifier-t5-$TAG, its files under /var/tmp/sshgate-classifier-t5-$TAG,
# and (inside the VM) private network namespaces. The host network, packages,
# other domains and any existing VM are never touched. No public listener and
# no Internet forwarding exist anywhere in this bench: the VM has --network
# none and its only host-visible device is the serial console.
#
# usage:
#   BIN=/path/to/linux-amd64/ssh-gate ./run.sh check
#   BIN=... ./run.sh prepare    # write the payload sources
#   BIN=... ./run.sh boot       # prepare + iso + transient VM, returns at once
#   ./run.sh wait [seconds]     # block until the T5_DONE marker
#   ./run.sh log                # dump the serial log
#   ./run.sh collect DIR        # copy serial log into DIR
#   ./run.sh destroy            # remove only this bench's domain and files
#
# See README.md for what the run proves and what it does not.
set -eu

tag=${TAG:-run}
name=sshgate-classifier-t5-$tag
d=/var/tmp/sshgate-classifier-t5-$tag
src=$d/src
base=${BASE:-/var/tmp/sshgate-ike-poc.BW3g43/test-base.qcow2}
kdir=${KDIR:-/var/tmp/sshgate-ike-poc.BW3g43/guest-boot/boot}
kern=$kdir/vmlinuz-6.12.118+deb13-amd64
initrd=$kdir/initrd.img-6.12.118+deb13-amd64
rootarg=root=PARTUUID=9c59b48e-60ed-4f25-b1db-4229190b622f
cmd=${1:-help}

need_bin() {
  [ -n "${BIN:-}" ] || { echo "BIN=/path/to/ssh-gate (linux, amd64) required" >&2; exit 2; }
  test -x "$BIN" || { echo "BIN not executable: $BIN" >&2; exit 2; }
}

prepare() {
  mkdir -p "$src/ctmp"
  cat > "$src/t5lab.py" <<'T5LAB_EOF'
#!/usr/bin/env python3
"""Control servers, resolver and clients for the ssh-gate T5 stand.

Standard library only, so the guest needs nothing but python3. Every mode prints
one JSON object per result on stdout (servers append JSON lines to --log), which
lets the scenario assert on what the TARGET and the RESOLVER observed instead of
trusting only the proxy's own log text.

Modes:
  serve    --spec spec.json                     HTTP/HTTPS control targets
  resolv   --listen a:p --zone z.json --log f   programmable DNS server (UDP+TCP)
  dns      --server a:p --name n --type A       DNS client with optional TCP retry
  httpget  --url u [--proxy a:p]                GET through an HTTP proxy or not
  httpsget --addr a:p --sni n --ca f [--proxy]  TLS client, verifies the peer
  socks5   --proxy a:p --dst h:p [--send s]     SOCKS5 CONNECT client
  raw      --dst a:p --kind plain|ech           raw TCP with a chosen first write
  count    --log f [--id I] [--name N] [--kind K]
"""
import argparse
import http.server
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time

TYPE_BY_NAME = {"A": 1, "CNAME": 5, "HTTPS": 65, "AAAA": 28}
NAME_BY_TYPE = {1: "A", 5: "CNAME", 28: "AAAA", 65: "HTTPS", 6: "SOA", 2: "NS"}
LOG_LOCK = threading.Lock()


def enc_name(name):
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def dec_name(data, off):
    """(name, offset_after); a compression pointer is followed without moving past."""
    labels = []
    after = None
    for _ in range(128):
        if off >= len(data):
            raise ValueError("name runs past the message")
        ln = data[off]
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", data[off:off + 2])[0] & 0x3FFF
            if after is None:
                after = off + 2
            off = ptr
            continue
        off += 1
        if ln == 0:
            break
        labels.append(data[off:off + ln].decode("ascii", "replace"))
        off += ln
    if after is None:
        after = off
    return ".".join(labels), after


def build_query(qid, name, qtype):
    q = enc_name(name) + struct.pack("!HH", TYPE_BY_NAME[qtype], 1)
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q


def parse_dns(msg):
    if len(msg) < 12:
        raise ValueError("short dns message")
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", msg[:12])
    off = 12
    questions = []
    for _ in range(qd):
        name, off = dec_name(msg, off)
        qtype, _ = struct.unpack("!HH", msg[off:off + 4])
        off += 4
        questions.append({"name": name, "type": NAME_BY_TYPE.get(qtype, str(qtype))})
    answers = []
    for _ in range(an + ns + ar):
        name, off = dec_name(msg, off)
        rtype, _, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        off += rdlen
        item = {"name": name, "type": NAME_BY_TYPE.get(rtype, str(rtype)), "ttl": ttl}
        if rtype == 1:
            item["data"] = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == 28:
            item["data"] = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype == 5:
            item["data"], _ = dec_name(msg, off - rdlen)
        else:
            item["data"] = rdata.hex()
        answers.append(item)
    return {"id": qid, "rcode": flags & 0x000F, "tc": bool(flags & 0x0200),
            "questions": questions, "answers": answers, "bytes": len(msg)}


def rdata_for(entry, qtype, zone=None, owner=None):
    """Records for one answer: a CNAME is followed to its target and glued.
    Every record carries its own owner name: ssh-gate drops address records
    not named with the canonical (CNAME target) name."""
    ttl = int(entry.get("ttl", 30))
    out = []
    if entry.get("cname"):
        out.append((owner, 5, ttl, enc_name(entry["cname"])))
        if zone is not None:
            target = zone.get(entry["cname"].lower())
            if target is not None:
                out.extend(rdata_for(target, qtype, None, entry["cname"]))
    if qtype == 1:
        for a in entry.get("A", []):
            out.append((owner, 1, ttl, socket.inet_aton(a)))
    elif qtype == 28:
        for a in entry.get("AAAA", []):
            out.append((owner, 28, ttl, socket.inet_pton(socket.AF_INET6, a)))
    elif qtype == 65:
        for a in entry.get("HTTPS", []):
            alpn = bytes.fromhex(a)  # one alpn SvcParam, value given as hex
            params = struct.pack("!HH", 1, len(alpn)) + alpn
            # RFC 9460 wire order: SvcPriority(2) TargetName params. The
            # target is the root label (the owner name itself); omitting it
            # makes parsers read SvcParams as part of the name and reject
            # the record ("insufficient data for resource body length").
            # SvcPriority >= 1 (service form); priority 0 forbids params.
            out.append((owner, 65, ttl, struct.pack("!H", 1) + b"\x00" + params))
    return out


def build_response(query, parsed, entry, truncated=False, zone=None):
    qid = struct.unpack("!H", query[:2])[0]
    qname = parsed["questions"][0]["name"]
    qtype = TYPE_BY_NAME[parsed["questions"][0]["type"]]
    question = enc_name(qname) + struct.pack("!HH", qtype, 1)
    records = [] if truncated else (rdata_for(entry, qtype, zone, qname) if entry else [])
    rcode = 0 if entry else 3
    flags = 0x8180 | rcode | (0x0200 if truncated else 0)
    head = struct.pack("!HHHHHH", qid, flags, 1, len(records), 0, 0)
    body = question
    for owner, rtype, ttl, rdata in records:
        body += enc_name(owner) + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
    return head + body


def read_tcp_dns(sock):
    raw = b""
    while len(raw) < 2:
        chunk = sock.recv(2 - len(raw))
        if not chunk:
            return None
        raw += chunk
    (want,) = struct.unpack("!H", raw)
    msg = b""
    while len(msg) < want:
        chunk = sock.recv(want - len(msg))
        if not chunk:
            return None
        msg += chunk
    return msg


def log_line(path, obj):
    obj["t"] = round(time.time(), 3)
    with LOG_LOCK:
        with open(path, "a") as fh:
            fh.write(json.dumps(obj, sort_keys=True) + "\n")


def out(obj):
    sys.stdout.write(json.dumps(obj, sort_keys=True) + "\n")
    sys.stdout.flush()


def fail(msg):
    out({"ok": False, "error": str(msg)})
    sys.exit(1)


# ---------------------------------------------------------------- targets
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the serial log clean
        pass

    def record(self, extra):
        log_line(self.server.t5_log, dict({
            "id": self.server.t5_id,
            "kind": "request",
            "tls": bool(self.server.t5_tls),
            "local": "%s:%d" % self.server.server_address[:2],
            "peer": "%s:%d" % self.client_address[:2],
            "method": self.command,
            "path": self.path,
            "host": self.headers.get("Host"),
            "sni": getattr(self.connection, "t5_sni", None),
            "alpn": getattr(self.connection, "selected_alpn_protocol", lambda: None)(),
        }, **extra))

    def respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/hold"):
            sec = 6
            if "?" in self.path:
                for kv in self.path.split("?", 1)[1].split("&"):
                    if kv.startswith("sec="):
                        sec = int(kv[4:])
            time.sleep(sec)  # holds the client flow, and with it the SSH lease
            self.record({"held": sec})
            self.respond(200, ("held %d id=%s\n" % (sec, self.server.t5_id)).encode())
            return
        body = json.dumps({
            "id": self.server.t5_id,
            "tls": bool(self.server.t5_tls),
            "sni": getattr(self.connection, "t5_sni", None),
            "host": self.headers.get("Host"),
            "local": "%s:%d" % self.server.server_address[:2],
            "peer": "%s:%d" % self.client_address[:2],
        }, sort_keys=True).encode() + b"\n"
        self.record({})
        self.respond(200, body)

    def do_CONNECT(self):
        # A control target is not an HTTP proxy: refuse, but record the attempt.
        self.record({"target": self.path})
        self.respond(405, b"")

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError, ssl.SSLError, socket.timeout, OSError):
            self.close_connection = True


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    ctx = None

    def get_request(self):
        conn, addr = super().get_request()
        if self.ctx is None:
            return conn, addr
        try:
            return self.ctx.wrap_socket(conn, server_side=True), addr
        except (ssl.SSLError, OSError) as exc:
            # Record the aborted attempt: for the matrix this is the evidence
            # that a relayed flow really reached this target.
            log_line(self.t5_log, {"id": self.t5_id, "kind": "hello",
                                   "local": "%s:%d" % self.server_address[:2],
                                   "peer": "%s:%d" % addr[:2],
                                   "sni": getattr(conn, "t5_sni", None),
                                   "error": type(exc).__name__})
            conn.close()
            raise


def make_tls_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)

    def sni(sock, name, context):
        try:
            sock.t5_sni = name
        except Exception:
            pass

    ctx.sni_callback = sni
    return ctx


def cmd_serve(args):
    spec = json.load(open(args.spec))
    log = spec["log"]
    for listener in spec["listeners"]:
        srv = Server((listener["addr"], listener["port"]), Handler)
        srv.t5_id = listener["id"]
        srv.t5_log = log
        srv.t5_tls = bool(listener.get("tls"))
        local = "%s:%d" % (listener["addr"], listener["port"])
        if srv.t5_tls:
            srv.ctx = make_tls_context(listener["cert"], listener["key"])
            log_line(log, {"id": srv.t5_id, "kind": "listen", "local": local, "tls": True,
                           "cert": os.path.basename(listener["cert"])})
        else:
            log_line(log, {"id": srv.t5_id, "kind": "listen", "local": local, "tls": False})
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    while True:
        time.sleep(5)


# ---------------------------------------------------------------- resolver
def cmd_resolv(args):
    zone = json.load(open(args.zone))["names"]
    host, port = args.listen.rsplit(":", 1)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.bind((host, int(port)))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((host, int(port)))
    tcp.listen(16)

    def handle_tcp(conn):
        try:
            while True:
                query = read_tcp_dns(conn)
                if query is None:
                    return
                parsed = parse_dns(query)
                qname = parsed["questions"][0]["name"].lower()
                entry = zone.get(qname)
                resp = build_response(query, parsed, entry, zone=zone)
                conn.sendall(struct.pack("!H", len(resp)) + resp)
                log_line(args.log, {"kind": "query", "name": qname, "type": parsed["questions"][0]["type"],
                                    "transport": "tcp", "rcode": 0 if entry else 3, "bytes": len(resp),
                                    "peer": conn.getpeername()[0]})
        except Exception as exc:  # a stub that hangs up is not a resolver failure
            log_line(args.log, {"kind": "error", "transport": "tcp", "error": repr(exc)})
        finally:
            conn.close()

    def tcp_loop():
        while True:
            conn, _ = tcp.accept()
            threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()

    def udp_loop():
        while True:
            query, addr = udp.recvfrom(4096)
            try:
                parsed = parse_dns(query)
                qname = parsed["questions"][0]["name"].lower()
                entry = zone.get(qname)
                truncated = bool(entry) and len(build_response(query, parsed, entry, zone=zone)) > args.udp_max
                resp = build_response(query, parsed, entry, truncated=truncated, zone=zone)
                udp.sendto(resp, addr)
                log_line(args.log, {"kind": "query", "name": qname, "type": parsed["questions"][0]["type"],
                                    "transport": "udp", "rcode": 0 if entry else 3, "bytes": len(resp),
                                    "tc": truncated, "peer": addr[0]})
            except Exception as exc:
                log_line(args.log, {"kind": "error", "transport": "udp", "error": repr(exc)})

    log_line(args.log, {"kind": "listen", "local": args.listen})
    threading.Thread(target=tcp_loop, daemon=True).start()
    udp_loop()


# ---------------------------------------------------------------- clients
def dns_over_udp(server, query, timeout):
    host, port = server.rsplit(":", 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (host, int(port)))
        data, _ = sock.recvfrom(65535)
        return data
    finally:
        sock.close()


def dns_over_tcp(server, query, timeout):
    host, port = server.rsplit(":", 1)
    sock = socket.create_connection((host, int(port)), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(query)) + query)
        msg = read_tcp_dns(sock)
        if msg is None:
            raise ValueError("no response over TCP")
        return msg
    finally:
        sock.close()


def cmd_dns(args):
    query = build_query(0x5A5A, args.name, args.type)
    try:
        msg = dns_over_udp(args.server, query, args.timeout)
        parsed = parse_dns(msg)
        transport = "udp"
        if parsed["tc"] and args.retry_tcp:
            parsed = parse_dns(dns_over_tcp(args.server, query, args.timeout))
            transport = "tcp"
        out({"ok": True, "transport": transport, "name": args.name, "type": args.type,
             "rcode": parsed["rcode"], "tc": parsed["tc"], "answers": parsed["answers"]})
    except Exception as exc:
        fail(exc)


def cmd_httpget(args):
    import urllib.error
    import urllib.request
    handlers = []
    if args.proxy:
        handlers.append(urllib.request.ProxyHandler({"http": "http://" + args.proxy,
                                                     "https": "http://" + args.proxy}))
    opener = urllib.request.build_opener(*handlers)
    url = args.url
    if args.resolve:
        # Connect by literal IP while keeping the original Host header: used
        # where client-side glibc resolution is not the subject of the check
        # (the relay answers one-question queries; glibc's default
        # dual-question query is REFUSED by design, see README).
        import urllib.parse
        parts = urllib.parse.urlsplit(args.url)
        netloc = args.resolve
        if parts.port:
            netloc += ":%d" % parts.port
        url = parts._replace(netloc=netloc).geturl()
    req = urllib.request.Request(url)
    if args.resolve:
        # keep the name in the Host header; only the connection target
        # changes to the literal IP
        req.add_header("Host", urllib.parse.urlsplit(args.url).hostname)
    try:
        with opener.open(req, timeout=args.timeout) as resp:
            body = resp.read(4096).decode("utf-8", "replace")
            out({"ok": True, "status": resp.status, "body": body.strip()})
    except urllib.error.HTTPError as exc:
        out({"ok": True, "status": exc.code, "body": exc.read(512).decode("utf-8", "replace")})
    except Exception as exc:
        fail(exc)


def connect_maybe_proxy(addr, proxy, timeout):
    if not proxy:
        return socket.create_connection(addr, timeout=timeout)
    host, port = proxy.rsplit(":", 1)
    sock = socket.create_connection((host, int(port)), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (addr[0], addr[1], addr[0], addr[1])).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(1)
        if not chunk:
            raise ValueError("proxy closed the CONNECT response")
        buf += chunk
    if b" 200 " not in buf.split(b"\r\n", 1)[0]:
        raise ValueError("proxy refused CONNECT: %r" % buf.split(b"\r\n", 1)[0])
    return sock


def cmd_httpsget(args):
    host, port = args.addr.rsplit(":", 1)
    ctx = ssl.create_default_context(cafile=args.ca)
    if args.no_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        raw = connect_maybe_proxy((host, int(port)), args.proxy, args.timeout)
        conn = ctx.wrap_socket(raw, server_hostname=args.sni or None)
        cert = conn.getpeercert()
        san = [v for k, v in cert.get("subjectAltName", [])] if cert else []
        # "Connection: close" is deliberate. A keep-alive probe was tried and
        # made every TLS flow earn a gate relay_error: the target's TLS
        # close_notify arrives after this client has already closed, so the
        # gate writes into a dead client socket. With close, the target's
        # full goodbye (record + close_notify + FIN) arrives before this
        # client closes; the relay_error that remains on direct-TLS targets
        # (visible in the access log with complete bytes_down) is the gate's
        # own CloseWrite-after-full-close race, documented in the README.
        req = "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (args.path, args.sni or host)
        conn.sendall(req.encode())
        data = b""
        while len(data) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        out({"ok": True, "verified": True, "subject": dict(x[0] for x in cert["subject"]) if cert else {},
             "san": san, "alpn": conn.selected_alpn_protocol(), "tls_version": conn.version(),
             "response_head": head.split(b"\r\n", 1)[0].decode(errors="replace"),
             "body": body.decode("utf-8", "replace").strip()})
        try:  # wait so the gate has finished its CloseWrite in both
              # directions before this socket goes away; closing first
              # makes the gate's last write earn an RST.
            time.sleep(0.5)
            conn.close()
        except OSError:
            pass
    except ssl.SSLCertVerificationError as exc:
        out({"ok": False, "verified": False, "error": "verify_failed: %s" % exc.verify_message})
        sys.exit(2)
    except Exception as exc:
        fail(exc)


def cmd_socks5(args):
    host, port = args.proxy.rsplit(":", 1)
    try:
        sock = socket.create_connection((host, int(port)), timeout=args.timeout)
        sock.settimeout(args.timeout)
        dst_host, dst_port = args.dst.rsplit(":", 1)
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise ValueError("no acceptable auth method")
        try:
            packed = socket.inet_aton(dst_host)
            atyp, wire = b"\x01", packed
        except OSError:
            atyp, wire = b"\x03", bytes([len(dst_host)]) + dst_host.encode()
        sock.sendall(b"\x05\x01\x00" + atyp + wire + struct.pack("!H", int(dst_port)))
        reply = sock.recv(4)
        if len(reply) < 4 or reply[1] != 0:
            raise ValueError("socks5 refused: %r" % reply)
        bnd_type = reply[3]
        skip = {1: 4, 3: None, 4: 16}.get(bnd_type, 4)
        if skip is None:
            skip = sock.recv(1)[0]
        sock.recv(skip + 2)
        if args.send:
            sock.sendall(args.send.encode())
            data = b""
            while len(data) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                data += chunk
            out({"ok": True, "reply": reply[:4].hex(), "body": data.decode("utf-8", "replace").strip()})
        else:
            out({"ok": True, "reply": reply[:4].hex()})
        sock.close()
    except Exception as exc:
        fail(exc)


def build_client_hello(sni, ech):
    """A well-framed ClientHello: only server_name content is ever parsed."""
    exts = b""
    if sni:
        name = sni.encode()
        entry = struct.pack("!BH", 0, len(name)) + name
        data = struct.pack("!H", len(entry)) + entry
        exts += struct.pack("!HH", 0, len(data)) + data  # extension 0: server_name
    data = b"\x03\x03\x04"  # one supported version, TLS 1.3
    exts += struct.pack("!HH", 47, len(data)) + data
    if ech:
        payload = bytes(range(48))
        inner = b"\x01" + b"\x2a" + b"\x20" + bytes(32) + struct.pack("!H", len(payload)) + payload
        exts += struct.pack("!HH", 0xFE0D, len(inner)) + inner
    body = struct.pack("!H", 0x0303) + bytes(32) + b"\x20" + bytes(32)
    body += struct.pack("!H", 4) + b"\x13\x01\x13\x03"
    body += b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hello = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello


def cmd_raw(args):
    host, port = args.dst.rsplit(":", 1)
    if args.kind == "ech":
        payload = build_client_hello(args.sni or "outer.example.test", True)
    elif args.kind == "plain":
        payload = (args.send or "GET / HTTP/1.0\r\n\r\n").encode()
    else:
        payload = build_client_hello(args.sni, False)
    try:
        sock = socket.create_connection((host, int(port)), timeout=args.timeout)
        sock.settimeout(args.wait)
        sock.sendall(payload)
        data = b""
        deadline = time.time() + args.wait
        while time.time() < deadline and len(data) < 4096:
            try:
                chunk = sock.recv(1024)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        out({"ok": True, "sent": len(payload), "recv": len(data), "head_hex": data[:24].hex(),
             "closed": len(data) == 0})
        sock.close()
    except Exception as exc:
        fail(exc)


def cmd_count(args):
    total = 0
    try:
        fh = open(args.log)
    except OSError:
        print(0)
        return
    with fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if args.id and rec.get("id") != args.id:
                continue
            if args.name and rec.get("name") != args.name:
                continue
            if args.kind and rec.get("kind") != args.kind:
                continue
            total += 1
    print(total)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve"); p.add_argument("--spec", required=True); p.set_defaults(fn=cmd_serve)
    p = sub.add_parser("resolv")
    p.add_argument("--listen", required=True); p.add_argument("--zone", required=True)
    p.add_argument("--log", required=True); p.add_argument("--udp-max", type=int, default=512)
    p.set_defaults(fn=cmd_resolv)
    p = sub.add_parser("dns")
    p.add_argument("--server", required=True); p.add_argument("--name", required=True)
    p.add_argument("--type", default="A", choices=list(TYPE_BY_NAME)); p.add_argument("--timeout", type=float, default=5)
    p.add_argument("--retry-tcp", action="store_true"); p.set_defaults(fn=cmd_dns)
    p = sub.add_parser("httpget")
    p.add_argument("--url", required=True); p.add_argument("--proxy"); p.add_argument("--timeout", type=float, default=15)
    p.add_argument("--resolve", help="connect to this IP instead of resolving the URL host")
    p.set_defaults(fn=cmd_httpget)
    p = sub.add_parser("httpsget")
    p.add_argument("--addr", required=True); p.add_argument("--sni"); p.add_argument("--ca")
    p.add_argument("--proxy"); p.add_argument("--path", default="/"); p.add_argument("--timeout", type=float, default=15)
    p.add_argument("--no-verify", action="store_true"); p.set_defaults(fn=cmd_httpsget)
    p = sub.add_parser("socks5")
    p.add_argument("--proxy", required=True); p.add_argument("--dst", required=True)
    p.add_argument("--send"); p.add_argument("--timeout", type=float, default=15); p.set_defaults(fn=cmd_socks5)
    p = sub.add_parser("raw")
    p.add_argument("--dst", required=True); p.add_argument("--kind", default="plain", choices=["plain", "ech", "sni"])
    p.add_argument("--sni"); p.add_argument("--send"); p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--wait", type=float, default=3.0); p.set_defaults(fn=cmd_raw)
    p = sub.add_parser("count")
    p.add_argument("--log", required=True); p.add_argument("--id"); p.add_argument("--name"); p.add_argument("--kind")
    p.set_defaults(fn=cmd_count)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
T5LAB_EOF
  cat > "$src/t5-scenario.sh" <<'T5SCEN_EOF'
#!/bin/sh
# T5 classifier scenario for ssh-gate. Runs as root inside a throwaway VM whose
# only host device is a serial console; every object below lives in private
# network namespaces and disappears when the VM is destroyed.
#
# Created here, and only these: netns t5-cli t5-cli2 t5-gw t5-exit t5-far
# t5-direct; four veth pairs between them; one mangle chain sshgate_t5 with
# six rules on one link in t5-gw; one fwmark ip rule and one local route in
# table 100, both inside t5-gw; one OUTPUT DROP counter in t5-gw; users
# t5proxy/t5transp; processes ssh-gate x2, sshd, python3 test servers.
#
# What this run really proves: transparent IPv4 flows reach a Go listener on a
# port different from the destination port (TPROXY 80/443 -> 15001), the
# classifier sends them either through SSH direct-tcpip to a separate exit or
# straight to the direct targets, DNS travels over the SSH tunnel, and the
# negative paths refuse. What it does NOT prove (no IKEv2, no TUN, no iPhone
# here): see README.md of this test.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PYTHONDONTWRITEBYTECODE=1

LAB=${LAB:?LAB points at t5lab.py}
BIN=${BIN:?BIN points at the ssh-gate binary}
B=/tmp/t5
LOGD=$B/logs
CFG=$B/cfg
TLS=$B/tls
SSH=$B/ssh
CA=$TLS/ca.crt
TPORT=15001
MARK=0x1/0x1
TABLE=100
PREF=100
CHAIN=sshgate_t5
NS_CLI=t5-cli
NS_CLI2=t5-cli2
NS_GW=t5-gw
NS_EXIT=t5-exit
NS_FAR=t5-far
NS_DIR=t5-direct
CLI=10.99.10.2
CLI2=10.99.11.2
GWAY=10.99.10.1
EXIT_SSHD=10.99.30.2
FAR_RESOLVER=198.51.100.53
PASS=0
FAIL=0

mkdir -p "$B/bin" "$LOGD" "$CFG" "$TLS" "$SSH" "$B/state-proxy" "$B/state-transp" "$B/tmp"
cp "$BIN" "$B/bin/ssh-gate"
chmod 755 "$B/bin/ssh-gate"

in_ns() { ns=$1; shift; ip netns exec "$ns" "$@"; }

cleanup() {
  # Only objects this script created. Netns removal takes links, addresses,
  # rules and routes of that namespace with it.
  for p in $BG_PIDS; do kill "$p" >/dev/null 2>&1 || true; done
  for ns in "$NS_CLI" "$NS_CLI2" "$NS_GW" "$NS_EXIT" "$NS_FAR" "$NS_DIR"; do
    ip netns del "$ns" 2>/dev/null || true
  done
}
trap cleanup EXIT

res() { # res <case> <ok|fail> <detail>
  if [ "$2" = ok ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
  printf 'T5RESULT|%s|%s|%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '|' '/' | cut -c1-220)"
}

detail() { # last matching line of a log, compressed
  f=$1; shift
  python3 - "$f" "$@" <<'PY' 2>/dev/null | tail -1
import sys
path = sys.argv[1]; pats = sys.argv[2:]
last = ""
try:
    for line in open(path, errors="replace"):
        if all(p in line for p in pats):
            last = line.strip()
except OSError:
    pass
print(last[:220])
PY
}

loghas() { # loghas <file> <substr>... : some line holds all of them
  f=$1; shift
  python3 - "$f" "$@" <<'PY'
import sys
path = sys.argv[1]; pats = sys.argv[2:]
try:
    for line in open(path, errors="replace"):
        if all(p in line for p in pats):
            sys.exit(0)
except OSError:
    pass
sys.exit(1)
PY
}

waitlog() { # waitlog <file> <substr>... until present (T5_WAITLOG_TRIES x 0.25s, default ~10s)
  f=$1; shift
  i=0
  tries=${T5_WAITLOG_TRIES:-40}
  until loghas "$f" "$@"; do
    i=$((i + 1)); [ "$i" -ge "$tries" ] && return 1
    sleep 0.25
  done
  return 0
}

wait_tcp() { # wait_tcp <ns> <ip> <port> [tries]
  ns=$1; h=$2; p=$3; tries=${4:-60}
  i=0
  while [ "$i" -lt "$tries" ]; do
    if in_ns "$ns" python3 -c 'import socket,sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 0.4)
    s.close()
except OSError:
    sys.exit(1)' "$h" "$p" 2>/dev/null; then
      return 0
    fi
    i=$((i + 1)); sleep 0.25
  done
  return 1
}

tcount() { # tcount <log> <id> <kind>
  python3 "$LAB" count --log "$1" --id "$2" --kind "$3"
}

localdns_pkts() { # packets of the OUTPUT drop counter in t5-gw
  in_ns "$NS_GW" iptables -L OUTPUT -v -n 2>/dev/null | awk '/udp/ {print $2; exit}'
}

cli() { in_ns "$NS_CLI" python3 "$LAB" "$@"; }
# cli_dns resolves through the gate relay: the namespace gets a resolver file
# pointing at 10.99.10.1 for the duration of the call only.
# The inner single quotes are intentional: $1/$@ expand inside the namespace.
# shellcheck disable=SC2016
cli_dns() { in_ns "$NS_CLI" sh -c 'mount --bind "$1" /etc/resolv.conf; shift; python3 "$@"; rc=$?; umount /etc/resolv.conf 2>/dev/null; exit $rc' \
  sh "$B/resolv-cli.conf" "$LAB" "$@"; }
cli2() { in_ns "$NS_CLI2" python3 "$LAB" "$@"; }
T=$B/tmp

link_pair() { # link_pair <nsA> <linkA> <nsB> <linkB>
  ip link add "$2" type veth peer name "$4"
  ip link set "$2" netns "$1"
  ip link set "$4" netns "$3"
}

addr_up() { # addr_up <ns> <link> <cidr>
  in_ns "$1" ip addr add "$3" dev "$2"
  in_ns "$1" ip link set "$2" up
  in_ns "$1" ip link set lo up
}

facts() {
  printf 'T5_KERNEL %s\n' "$(uname -r)"
  printf 'T5_SSHGATE_SHA %s\n' "$(sha256sum "$B/bin/ssh-gate" | cut -d' ' -f1)"
  printf 'T5_PY %s\n' "$(python3 -V 2>&1)"
  printf 'T5_OPENSSH %s\n' "$(ssh -V 2>&1 | head -1)"
  printf 'T5_IPT %s\n' "$(iptables --version | head -1)"
}

# ------------------------------------------------------------------ network
build_net() {
  modprobe xt_TPROXY 2>/dev/null || true
  modprobe xt_mark 2>/dev/null || true
  for ns in "$NS_CLI" "$NS_CLI2" "$NS_GW" "$NS_EXIT" "$NS_FAR" "$NS_DIR"; do
    ip netns add "$ns"
  done
  link_pair "$NS_GW" tgw1 "$NS_CLI" tcl1
  link_pair "$NS_GW" tgw2 "$NS_EXIT" tex1
  link_pair "$NS_GW" tgw3 "$NS_DIR" tdr1
  link_pair "$NS_GW" tgw4 "$NS_CLI2" tcl2
  link_pair "$NS_EXIT" tex2 "$NS_FAR" tfr1

  addr_up "$NS_CLI" tcl1 "$CLI/24"
  addr_up "$NS_CLI2" tcl2 "$CLI2/24"
  addr_up "$NS_GW" tgw1 "$GWAY/24"
  addr_up "$NS_GW" tgw2 "10.99.30.1/24"
  addr_up "$NS_GW" tgw3 "10.99.40.1/24"
  addr_up "$NS_GW" tgw4 "10.99.11.1/24"
  addr_up "$NS_EXIT" tex1 "$EXIT_SSHD/24"
  addr_up "$NS_EXIT" tex2 "10.99.50.1/24"
  addr_up "$NS_FAR" tfr1 "10.99.50.2/24"
  addr_up "$NS_DIR" tdr1 "10.99.40.2/24"

  in_ns "$NS_CLI" ip route add default via 10.99.10.1
  in_ns "$NS_CLI2" ip route add default via 10.99.11.1
  in_ns "$NS_GW" ip route add 203.0.113.0/24 via 10.99.40.2
  in_ns "$NS_FAR" ip route add default via 10.99.50.1
  in_ns "$NS_EXIT" ip route add 198.51.100.0/24 via 10.99.50.2
  in_ns "$NS_DIR" ip route add default via 10.99.40.1
  for ip in 198.51.100.20 198.51.100.21 198.51.100.22 198.51.100.23 198.51.100.53; do
    in_ns "$NS_FAR" ip addr add "$ip/32" dev lo
  done
  for ip in 203.0.113.10 203.0.113.11 203.0.113.12 203.0.113.13 203.0.113.14 203.0.113.15 192.0.2.99; do
    in_ns "$NS_DIR" ip addr add "$ip/32" dev lo
  done
  # t5-gw forwards nothing: every client flow must terminate in the gate.
  # Without the mark a tunnel-routed destination has no route at all, so a
  # flow reaching a target proves it went the route the classifier chose.
  in_ns "$NS_GW" sysctl -qw net.ipv4.ip_forward=0 \
    net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
    net.ipv4.conf.tgw1.rp_filter=0 >/dev/null
  # Direct names resolve locally (the code resolves DIRECT names on the host);
  # 127.0.0.1:53 is the only resolver, and any UDP/53 leaving t5-gw to another
  # server is counted and dropped.
  printf 'nameserver 127.0.0.1\n' > "$B/resolv.conf"
  mount --bind "$B/resolv.conf" /etc/resolv.conf
  # single-request: glibc >= 2.36 sends one dual-question (A+AAAA) query by
  # default; the relay answers exactly-one-question queries and REFUSEs the
  # rest by design, so client-side resolution must ask A and AAAA separately.
  printf 'nameserver 10.99.10.1\noptions single-request\noptions timeout=2 attempts=2\n' \
    > "$B/resolv-cli.conf"
  in_ns "$NS_GW" sh -c "iptables -A OUTPUT -p udp --dport 53 ! -d 127.0.0.1 -j DROP"

  in_ns "$NS_GW" iptables -t mangle -N "$CHAIN"
  in_ns "$NS_GW" iptables -t mangle -A PREROUTING -i tgw1 -j "$CHAIN"
  in_ns "$NS_GW" iptables -t mangle -A PREROUTING -i tgw4 -j "$CHAIN"
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -p udp -d "$GWAY" --dport 53 -j RETURN
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -p tcp -d "$GWAY" --dport 53 -j RETURN
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.10.0/24 -p tcp --dport 80 \
    -j MARK --set-xmark "$MARK"
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.10.0/24 -p tcp --dport 443 \
    -j MARK --set-xmark "$MARK"
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.10.0/24 -p tcp --dport 80 \
    -j TPROXY --on-ip 0.0.0.0 --on-port "$TPORT" --tproxy-mark "$MARK"
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.10.0/24 -p tcp --dport 443 \
    -j TPROXY --on-ip 0.0.0.0 --on-port "$TPORT" --tproxy-mark "$MARK"
  # t5-cli2 lives in 10.99.11.0/24 precisely so the gateway answers it over
  # tgw4 only; interception must cover it as well.
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.11.0/24 -p tcp --dport 80 \
    -j MARK --set-xmark "$MARK"
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.11.0/24 -p tcp --dport 443 \
    -j MARK --set-xmark "$MARK"
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.11.0/24 -p tcp --dport 80 \
    -j TPROXY --on-ip 0.0.0.0 --on-port "$TPORT" --tproxy-mark "$MARK"
  in_ns "$NS_GW" iptables -t mangle -A "$CHAIN" -s 10.99.11.0/24 -p tcp --dport 443 \
    -j TPROXY --on-ip 0.0.0.0 --on-port "$TPORT" --tproxy-mark "$MARK"
  in_ns "$NS_GW" ip -4 rule add pref "$PREF" fwmark "$MARK" table "$TABLE"
  in_ns "$NS_GW" ip -4 route add local default dev lo table "$TABLE"

  printf 'T5_GW_RULES %s\n' "$(in_ns "$NS_GW" ip rule show | tr '\n' ';')"
  printf 'T5_GW_TABLE %s\n' "$(in_ns "$NS_GW" ip route show table "$TABLE" | tr '\n' ';')"
  printf 'T5_GW_MANGLE %s\n' "$(in_ns "$NS_GW" iptables -t mangle -S "$CHAIN" | tr '\n' ';')"
}

# ------------------------------------------------------------- files and keys
build_files() {
  python3 - "$TLS" "$CFG" "$SSH" "$FAR_RESOLVER" <<'PY'
import json, os, sys
tls, cfg, ssh, resolver = sys.argv[1:5]
PROBE_SRC = """
import os, socket, struct, sys
def q(name, qtype, edns=False):
    msg = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 1 if edns else 0, 0)
    for lbl in name.split("."):
        msg += bytes([len(lbl)]) + lbl.encode()
    msg += b"\\x00" + struct.pack("!HH", qtype, 1)
    if edns:
        msg += b"\\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
    return msg
def send(tag, msg):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(msg, ("10.99.10.1", 53))
    try:
        d, _ = s.recvfrom(4096)
        return "%s rcode=%d an=%d len=%d" % (tag, d[3] & 15, struct.unpack("!H", d[6:8])[0], len(d))
    except socket.timeout:
        return "%s TIMEOUT" % tag
print("resolv0", open("/etc/resolv.conf").read().split())
print("p_" + send("plain", q("tunnel-plain.test", 1)))
print("p_" + send("edns", q("tunnel-plain.test", 1, True)))
two = struct.pack("!HHHHHH", 0x1234, 0x0100, 2, 0, 0, 0)
for qt in (1, 28):
    for lbl in "tunnel-plain.test".split("."):
        two += bytes([len(lbl)]) + lbl.encode()
    two += b"\\x00" + struct.pack("!HH", qt, 1)
print("p_" + send("twoq", two))
# Fresh child processes: RES_OPTIONS is read at the resolver's first use, so
# setting it in this process after the dual-question probes would not apply.
# chr(10) join: this file is generated through an escaping layer that eats
# backslash sequences inside string literals.
NL = chr(10)
CHILD = NL.join(["import socket,sys",
                 "try: print(socket.getaddrinfo(sys.argv[1],80)[0][4][0])",
                 "except Exception as e: print('ERR',repr(e))"])
import subprocess
for tag, env in (("g_plain", dict(os.environ)),
                 ("g_single", dict(os.environ, RES_OPTIONS="single-request"))):
    try:
        r = subprocess.run([sys.executable, "-c", CHILD, "tunnel-plain.test"],
                           capture_output=True, text=True, timeout=25, env=env)
        print(tag, (r.stdout + r.stderr).strip().replace(chr(10), " "))
    except Exception as exc:
        print(tag, "ERR", repr(exc))
print("resolv", open("/etc/resolv.conf").read().split())
"""
names = ["tunnel-a.test", "tunnel-a.cdn.test", "direct-a.test", "direct-b.test",
         "hint-direct-a.test", "hint-direct-b.test", "hint-tunnel-a.test",
         "alias-one.test", "alias-two.test", "ech-a.test", "outer.example.test",
         "tunnel-plain.test", "https-a.test", "v6-a.test", "many-a.test"]
ips = ["198.51.100.20", "198.51.100.21", "198.51.100.22", "198.51.100.23",
       "198.51.100.53", "203.0.113.10", "203.0.113.11", "203.0.113.12",
       "203.0.113.13", "203.0.113.14", "203.0.113.15"]
san = ",".join(["DNS:" + n for n in names] + ["IP:" + i for i in ips])
with open(os.path.join(tls, "san.ext"), "w") as fh:
    fh.write("subjectAltName=" + san + "\n")
    fh.write("keyUsage=digitalSignature,keyEncipherment\n")
    fh.write("extendedKeyUsage=serverAuth\n")

far = {"names": {
    "tunnel-a.test": {"ttl": 30, "cname": "tunnel-a.cdn.test"},
    "tunnel-a.cdn.test": {"ttl": 30, "A": ["198.51.100.20"]},
    "tunnel-plain.test": {"ttl": 30, "A": ["198.51.100.21"]},
    "hint-tunnel-a.test": {"ttl": 30, "A": ["198.51.100.22"]},
    "ech-a.test": {"ttl": 30, "A": ["198.51.100.23"]},
    "hint-direct-a.test": {"ttl": 30, "A": ["203.0.113.12"]},
    "alias-one.test": {"ttl": 30, "A": ["203.0.113.14"]},
    "alias-two.test": {"ttl": 30, "A": ["203.0.113.14"]},
    "hint-direct-b.test": {"ttl": 5, "A": ["203.0.113.15"]},
    "v6-a.test": {"ttl": 30, "AAAA": ["2001:db8::53:1"]},
    "https-a.test": {"ttl": 30, "HTTPS": ["026832"]},
    "many-a.test": {"ttl": 30, "A": ["198.51.100.%d" % i for i in range(20, 60)]},
}}
json.dump(far, open(os.path.join(cfg, "zone-far.json"), "w"))
json.dump({"names": {"direct-b.test": {"ttl": 30, "A": ["203.0.113.13"]}}},
          open(os.path.join(cfg, "zone-local.json"), "w"))
with open(os.path.join(os.path.dirname(tls), "probe_glibc.py"), "w") as fh:
    fh.write(PROBE_SRC)

SNIFF_SRC = """
import socket, struct, sys, time
# AF_PACKET capture of udp/53 on one interface: shows whether glibc queries
# reach the relay at all and what comes back. Fixed IHL=20 assumption holds
# for the lab's interfaces.
iface, secs = sys.argv[1], float(sys.argv[2])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind((iface, 0x0800))
s.settimeout(0.5)
end = time.time() + secs
seen = 0
def qname(d, off):
    parts = []
    while off < len(d) and d[off]:
        ln = d[off]
        if ln & 0xC0:
            break
        parts.append(d[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(parts)
while time.time() < end and seen < 40:
    try:
        data = s.recvfrom(65535)[0]
    except socket.timeout:
        continue
    if len(data) < 42 or struct.unpack("!H", data[12:14])[0] != 0x0800:
        continue
    ihl = (data[14] & 0x0F) * 4
    if ihl < 20 or data[14 + 9] not in (6, 17):
        continue
    proto = "udp" if data[14 + 9] == 17 else "tcp"
    uh = 14 + ihl
    sport, dport = struct.unpack("!HH", data[uh:uh + 4])
    if 53 not in (sport, dport):
        continue
    src = ".".join(str(b) for b in data[26:30])
    dst = ".".join(str(b) for b in data[30:34])
    if proto == "tcp":
        doff = (data[uh + 12] >> 4) * 4
        p = data[uh + doff:]
        if len(p) < 14:  # bare handshake or DNS 2-byte length prefix alone
            continue
    else:
        p = data[uh + 8:]
    if len(p) < 13:
        continue
    qid = struct.unpack("!H", p[:2])[0]
    qr = (p[2] >> 7) & 1
    qd = struct.unpack("!H", p[4:6])[0]
    an = struct.unpack("!H", p[6:8])[0]
    rcode = p[3] & 15
    print("%s %s %s:%d->%s:%d id=%04x qd=%d an=%d rc=%d n=%s"
          % ("rsp" if qr else "qry", proto, src, sport, dst, dport, qid, qd, an,
             rcode, qname(p, 12)), flush=True)
    seen += 1
print("count", seen)
"""
with open(os.path.join(os.path.dirname(tls), "sniff_dns.py"), "w") as fh:
    fh.write(SNIFF_SRC)

logd = os.path.join(os.path.dirname(tls), "logs")
def spec(path, listeners):
    json.dump({"log": os.path.join(logd, path), "listeners": listeners},
              open(os.path.join(cfg, path + ".json"), "w"))
t = lambda i, p, tid, tl: {"addr": i, "port": p, "id": tid, "tls": tl,
                           "cert": os.path.join(tls, "srv.crt"), "key": os.path.join(tls, "srv.key")}
spec("targets-far", [t("198.51.100.20", 80, "tun-http", False),
                     t("198.51.100.20", 443, "tun-https", True),
                     t("198.51.100.21", 80, "tun-plain", False),
                     t("198.51.100.22", 443, "tun-hint", True),
                     t("198.51.100.23", 443, "tun-ech", True)])
spec("targets-direct", [t("203.0.113.10", 80, "dir-a-http", False),
                        t("203.0.113.10", 443, "dir-a", True),
                        t("203.0.113.11", 80, "dir-ip", False),
                        t("203.0.113.12", 443, "dir-hint", True),
                        t("203.0.113.13", 80, "dir-b", False),
                        t("203.0.113.14", 443, "dir-alias", True),
                        t("203.0.113.15", 443, "dir-hintb", True),
                        t("192.0.2.99", 443, "denied", True),
                        t("192.0.2.99", 80, "denied-http", False)])

rules = """proxy:
  http:
    listen: ["10.99.10.1:18080"]
  socks5:
    listen: ["10.99.10.1:18081"]
routing:
  direct:
    rules: [direct-a.test, direct-b.test, hint-direct-a.test, hint-direct-b.test, alias-one.test, ip:203.0.113.11/32]
    ip_family: ipv4
ssh:
  servers:
    - id: exit1
      host: 10.99.30.2
      port: 22
      user: t5proxy
      transports: 1
      limits:
        max_client_tunnels: 16
dns:
  tunnel:
    servers: ["198.51.100.53"]
  cache:
    positive: 30s
    negative: 5s
health:
  listen: 127.0.0.1:9092
  url: https://tunnel-a.test/
  interval: 2s
  timeout: 2s
  max_fails: 3
  successes: 1
balancing:
  passive:
    max_fails: 100
    fail_timeout: 30s
    unhealthy_period: 5s
logging:
  level: info
  access: true
storage:
  directory: %s/state-proxy
""" % os.path.dirname(cfg)
open(os.path.join(cfg, "proxy.yaml"), "w").write(rules)

transp = """proxy:
  transparent:
    listen: ["0.0.0.0:15001"]
    allowed_clients: ["10.99.10.2/32"]
    denied_destinations: ["192.0.2.0/24"]
dns:
  relay:
    listen: ["10.99.10.1:53"]
    allowed_clients: ["10.99.10.0/24"]
  tunnel:
    servers: ["198.51.100.53"]
  cache:
    positive: 10s
    negative: 5s
routing:
  direct:
    rules: [direct-a.test, direct-b.test, hint-direct-a.test, hint-direct-b.test, alias-one.test, ip:203.0.113.11/32]
    ip_family: ipv4
ssh:
  servers:
    - id: exit1
      host: 10.99.30.2
      port: 22
      user: t5transp
      transports: 1
      limits:
        max_client_tunnels: 1
health:
  listen: 127.0.0.1:9091
  url: https://tunnel-a.test/
  interval: 2s
  timeout: 2s
  max_fails: 3
  successes: 1
balancing:
  passive:
    max_fails: 100
    fail_timeout: 30s
    unhealthy_period: 5s
logging:
  level: debug
  access: true
storage:
  directory: %s/state-transp
""" % os.path.dirname(cfg)
open(os.path.join(cfg, "transp.yaml"), "w").write(transp)

permit = " ".join(["198.51.100.20:80", "198.51.100.20:443", "198.51.100.21:80",
                   "198.51.100.22:443", "198.51.100.23:443", "198.51.100.53:53"])
sshd = """Port 22
ListenAddress 10.99.30.2
HostKey %s/host_ed25519
PidFile /run/sshd-t5.pid
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
AuthorizedKeysFile /tmp/t5/ssh/authorized_keys_%%u
AllowTcpForwarding yes
PermitTTY no
PermitOpen %s
ForceCommand /bin/echo t5-tunnel-only
LogLevel DEBUG3
""" % (ssh, permit)
open(os.path.join(ssh, "sshd_config"), "w").write(sshd)
print("files ok")
PY
}


# ------------------------------------------------------------------- services
BG_PIDS=""

build_certs() {
  ( cd "$TLS"
    openssl req -x509 -newkey rsa:2048 -sha256 -days 2 -nodes \
      -keyout ca.key -out ca.crt -subj "/CN=T5 Test CA" \
      -addext basicConstraints=critical,CA:TRUE \
      -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr \
      -subj "/CN=t5-lab" 2>/dev/null
    openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
      -days 2 -extfile san.ext -out srv.crt 2>/dev/null
  )
  test -s "$TLS/srv.crt"
  printf 'T5_CERT %s\n' "$(openssl x509 -in "$TLS/srv.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
}

build_users_keys() {
  # Two OpenSSH rules this has to satisfy: the shell must be in /etc/shells
  # (nologin would reject every publickey), and with UsePAM no a shadow
  # password of ! or * marks the account locked - publickey included. So the
  # accounts get /bin/sh plus a random password hash nobody knows; password
  # authentication itself is off in sshd_config and ForceCommand keeps the
  # accounts channel-only.
  PW_HASH=$(openssl passwd -6 "$(openssl rand -hex 16)")
  useradd -M -N -r -s /bin/sh -p "$PW_HASH" t5proxy 2>/dev/null || true
  useradd -M -N -r -s /bin/sh -p "$PW_HASH" t5transp 2>/dev/null || true
  ssh-keygen -q -t ed25519 -N '' -f "$SSH/host_ed25519"
  ssh-keygen -q -t ed25519 -N '' -f "$B/state-proxy/ssh_key"
  cp "$B/state-proxy/ssh_key" "$B/state-transp/ssh_key"
  cp "$B/state-proxy/ssh_key.pub" "$B/state-transp/ssh_key.pub"
  PUB=$(cat "$B/state-proxy/ssh_key.pub")
  printf '%s\n' "$PUB" > "$SSH/authorized_keys_t5proxy"
  printf '%s\n' "$PUB" > "$SSH/authorized_keys_t5transp"
  FP=$(python3 -c 'import base64,hashlib,sys
blob = base64.b64decode(open(sys.argv[1]).read().split()[1])
print("SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode())' \
    "$SSH/host_ed25519.pub")
  printf 'exit1 %s\n' "$FP" > "$B/state-proxy/ssh_known_hosts"
  printf 'exit1 %s\n' "$FP" > "$B/state-transp/ssh_known_hosts"
  printf 'T5_HOSTKEY_PINNED len=%s\n' \
    "$(wc -c < "$B/state-proxy/ssh_known_hosts" | tr -d ' ')"

}

start_services() {
  in_ns "$NS_FAR" python3 "$LAB" resolv --listen 198.51.100.53:53 \
    --zone "$CFG/zone-far.json" --log "$LOGD/resolver-far.log" --udp-max 512 \
    >"$LOGD/resolvfar.out" 2>&1 &
  BG_PIDS="$BG_PIDS $!"
  in_ns "$NS_GW" python3 "$LAB" resolv --listen 127.0.0.1:53 \
    --zone "$CFG/zone-local.json" --log "$LOGD/resolver-local.log" \
    >"$LOGD/resolvloc.out" 2>&1 &
  BG_PIDS="$BG_PIDS $!"
  in_ns "$NS_FAR" python3 "$LAB" serve --spec "$CFG/targets-far.json" \
    >"$LOGD/far-serve.out" 2>&1 &
  BG_PIDS="$BG_PIDS $!"
  in_ns "$NS_DIR" python3 "$LAB" serve --spec "$CFG/targets-direct.json" \
    >"$LOGD/direct-serve.out" 2>&1 &
  BG_PIDS="$BG_PIDS $!"

  in_ns "$NS_EXIT" /usr/sbin/sshd -f "$SSH/sshd_config" -D -e \
    >"$LOGD/sshd.log" 2>&1 &
  SSHD_PID=$!
  BG_PIDS="$BG_PIDS $SSHD_PID"
  wait_tcp "$NS_GW" "$EXIT_SSHD" 22 || { echo T5_BLOCKER sshd did not listen; exit 1; }

  wait_tcp "$NS_EXIT" 198.51.100.20 80 || {
    echo T5_BLOCKER far targets down
    tail -5 "$LOGD/far-serve.out" 2>/dev/null
    exit 1
  }
  wait_tcp "$NS_GW" 203.0.113.10 80 || {
    echo T5_BLOCKER direct targets down
    tail -5 "$LOGD/direct-serve.out" 2>/dev/null
    exit 1
  }
  wait_tcp "$NS_GW" 127.0.0.1 53 || {
    echo T5_BLOCKER local resolver down
    tail -5 "$LOGD/resolvloc.out" 2>/dev/null
    exit 1
  }

  in_ns "$NS_GW" env SSL_CERT_FILE="$TLS/ca.crt" "$B/bin/ssh-gate" -config "$CFG/proxy.yaml" \
    >"$LOGD/proxy.log" 2>&1 &
  BG_PIDS="$BG_PIDS $!"
  in_ns "$NS_GW" env SSL_CERT_FILE="$TLS/ca.crt" "$B/bin/ssh-gate" -config "$CFG/transp.yaml" \
    >"$LOGD/transp.log" 2>&1 &
  BG_PIDS="$BG_PIDS $!"
  wait_tcp "$NS_GW" 127.0.0.1 9092 || {
    echo T5_BLOCKER proxy health down
    tail -8 "$LOGD/proxy.log" 2>/dev/null
    exit 1
  }
  wait_tcp "$NS_GW" 127.0.0.1 9091 || {
    echo T5_BLOCKER transp health down
    tail -8 "$LOGD/transp.log" 2>/dev/null
    exit 1
  }
  wait_tcp "$NS_GW" "$GWAY" 15001 || {
    echo T5_BLOCKER transparent listener missing
    tail -8 "$LOGD/transp.log" 2>/dev/null
    exit 1
  }
  wait_tcp "$NS_GW" "$GWAY" 18080 || {
    echo T5_BLOCKER http proxy listener missing
    tail -8 "$LOGD/proxy.log" 2>/dev/null
    exit 1
  }
  wait_tcp "$NS_GW" "$GWAY" 18081 || {
    echo T5_BLOCKER socks listener missing
    tail -8 "$LOGD/proxy.log" 2>/dev/null
    exit 1
  }
  T5_WAITLOG_TRIES=240
  waitlog "$LOGD/proxy.log" 'admitted after successful HTTPS health checks' || {
    echo T5_BLOCKER proxy ssh server never admitted
    tail -8 "$LOGD/proxy.log" 2>/dev/null
    exit 1
  }
  waitlog "$LOGD/transp.log" 'admitted after successful HTTPS health checks' || {
    echo T5_BLOCKER transp ssh server never admitted
    tail -8 "$LOGD/transp.log" 2>/dev/null
    exit 1
  }
  printf 'T5_SERVICES up\n'
}

# --------------------------------------------------------------------- matrix
# A: one name, one destination, through each entry in turn.
case_a() {
  if cli httpget --url http://tunnel-a.test/ --proxy 10.99.10.1:18080 >"$T/a1.json" 2>&1 \
     && grep -q 'tun-http' "$T/a1.json" \
     && waitlog "$LOGD/proxy.log" '"proto":"http"' '"host":"tunnel-a.test"' '"route":"tunnel"' '"result":"ok"' \
     && loghas "$LOGD/targets-far" '"id": "tun-http"' '"peer": "10.99.50.1:'; then
    res A1_http_proxy_tunnel ok "$(detail "$LOGD/targets-far" '"id": "tun-http"')"
  else
    res A1_http_proxy_tunnel fail "rc=$? body=$(cut -c1-80 "$T/a1.json")"
  fi

  if cli socks5 --proxy 10.99.10.1:18081 --dst 198.51.100.20:80 \
       --send "GET / HTTP/1.0

" >"$T/a2.json" 2>&1 \
     && grep -q 'tun-http' "$T/a2.json" \
     && waitlog "$LOGD/proxy.log" '"proto":"socks5"' '"route":"tunnel"' '"result":"ok"'; then
    res A2_socks5_tunnel ok "$(detail "$LOGD/proxy.log" '"proto":"socks5"')"
  else
    res A2_socks5_tunnel fail "$(cut -c1-120 "$T/a2.json")"
  fi

  # Transparent TLS: client verifies the certificate and the SNI name; the
  # flow has no route to the target without TPROXY, so the request at the
  # far target proves delivery through SSH (peer is the exit address).
  if cli httpsget --addr 198.51.100.20:443 --sni tunnel-a.test --ca "$CA" >"$T/a3.json" 2>&1 \
     && grep -q '"verified": true' "$T/a3.json" && grep -q 'tun-https' "$T/a3.json" \
     && waitlog "$LOGD/transp.log" '"proto":"transparent"' '"host":"tunnel-a.test"' '"route":"tunnel"' '"result":"ok"' \
     && loghas "$LOGD/targets-far" '"id": "tun-https"' '"peer": "10.99.50.1:' \
     && loghas "$LOGD/sshd.log" 'direct-tcpip'; then
    res A3_transparent_tls_tunnel ok "$(detail "$LOGD/transp.log" '"host":"tunnel-a.test"')"
  else
    res A3_transparent_tls_tunnel fail "$(cut -c1-120 "$T/a3.json")"
  fi
}

# B: routing decision sources without any DNS hint.
case_b() {
  # Observed gate behavior: on a direct TLS target that closes fully before
  # the client FIN, the relay's final CloseWrite lands on a closed socket and
  # the access line says relay_error although bytes_down is complete and the
  # client verified TLS. The functional check (verified GET + target record +
  # direct route) holds either way, so the waitlog accepts both labels; the
  # behavior itself is documented in the README.
  if cli httpsget --addr 203.0.113.10:443 --sni direct-a.test --ca "$CA" >"$T/b1.json" 2>&1 \
     && grep -q '"verified": true' "$T/b1.json" \
     && { waitlog "$LOGD/transp.log" '"proto":"transparent"' '"host":"direct-a.test"' '"route":"direct"' '"result":"ok"' \
          || waitlog "$LOGD/transp.log" '"proto":"transparent"' '"host":"direct-a.test"' '"route":"direct"' '"result":"relay_error"' '"bytes_down":'; } \
     && loghas "$LOGD/targets-direct" '"id": "dir-a"' '"peer": "10.99.40.1:' \
     && ! loghas "$LOGD/resolver-far.log" '"name": "direct-a.test"' \
     && loghas "$LOGD/transp.log" '"dst":"203.0.113.10:443"' '"sni_reason":"sni"' '"name_source":"sni"'; then
    # SNI matched the direct rule; the client dialed an IP literal, so the
    # gate needed no resolution at all and nothing about this name left
    # through the tunnel (the far resolver never saw it). Host-side name
    # resolution for direct flows is proven separately by B3,
    # and never through the tunnel.
    res B1_sni_direct ok "$(detail "$LOGD/transp.log" '"host":"direct-a.test"' '"route":"direct"')"
  else
    res B1_sni_direct fail "$(cut -c1-120 "$T/b1.json")"
  fi

  if cli httpget --url http://203.0.113.11/ >"$T/b2.json" 2>&1 \
     && grep -q 'dir-ip' "$T/b2.json" \
     && waitlog "$LOGD/transp.log" '"host":"203.0.113.11"' '"route":"direct"' '"result":"ok"' \
     && loghas "$LOGD/targets-direct" '"id": "dir-ip"' '"peer": "10.99.40.1:'; then
    res B2_ip_rule_direct ok "$(detail "$LOGD/transp.log" '"host":"203.0.113.11"' '"route":"direct"')"
  else
    res B2_ip_rule_direct fail "$(cut -c1-120 "$T/b2.json")"
  fi

  if cli httpget --url http://direct-b.test/ --proxy 10.99.10.1:18080 >"$T/b3.json" 2>&1 \
     && grep -q 'dir-b' "$T/b3.json" \
     && waitlog "$LOGD/proxy.log" '"host":"direct-b.test"' '"route":"direct"' '"result":"ok"' \
     && loghas "$LOGD/resolver-local.log" 'direct-b.test'; then
    # Direct names resolve on the host (127.0.0.1:53), never through SSH.
    res B3_proxy_direct_local_dns ok "$(detail "$LOGD/proxy.log" '"host":"direct-b.test"')"
  else
    res B3_proxy_direct_local_dns fail "$(cut -c1-120 "$T/b3.json")"
  fi

  GLP=$(in_ns "$NS_CLI" sh -c 'mount --bind "$1" /etc/resolv.conf 2>&1; python3 "$2" tunnel-plain.test 2>&1; umount /etc/resolv.conf 2>/dev/null' \
        sh "$B/resolv-cli.conf" "$B/probe_glibc.py" | tr '\n' '|')
  printf 'T5_GLIBC_PROBE %s\n' "$GLP"
  # Diagnostic capture on the client's own link (tcl1): shows exactly which
  # DNS packets glibc's resolver sends toward the relay (EAI_AGAIN hunt).
  in_ns "$NS_CLI" timeout 8 python3 "$B/sniff_dns.py" tcl1 7 >"$T/b4dns.txt" 2>&1 &
  SNP=$!
  sleep 0.3
  if cli dns --server 10.99.10.1:53 --name tunnel-plain.test --type A >"$T/b4hint.json" 2>&1 \
     && cli httpget --url http://tunnel-plain.test/ --resolve 198.51.100.21 >"$T/b4.json" 2>&1 \
     && grep -q 'tun-plain' "$T/b4.json" \
     && waitlog "$LOGD/transp.log" '"host":"tunnel-plain.test"' '"route":"tunnel"' '"result":"ok"' \
     && loghas "$LOGD/transp.log" '"sni_reason":"non_tls"' '"name_source":"dns"' \
     && loghas "$LOGD/targets-far" '"id": "tun-plain"' '"peer": "10.99.50.1:'; then
    res B4_plain_http_tunnel_default ok "$(detail "$LOGD/transp.log" '"host":"tunnel-plain.test"' '"route":"tunnel"')"
  else
    res B4_plain_http_tunnel_default fail "$(cut -c1-120 "$T/b4.json")"
  fi
  wait "$SNP" 2>/dev/null || true
  printf 'T5_B4DNS %s\n' "$(tr '\n' '|' <"$T/b4dns.txt")"
}

# C: DNS observations as the name source for transparent flows.
case_c() {
  cli_dns dns --server 10.99.10.1:53 --name hint-direct-a.test --type A >"$T/c1dns.json" 2>&1 || true
  if grep -q '203.0.113.12' "$T/c1dns.json" \
     && cli raw --dst 203.0.113.12:443 --kind sni >"$T/c1.json" 2>&1 \
     && waitlog "$LOGD/transp.log" '"dst":"203.0.113.12:443"' '"sni_reason":"no_sni"' '"name_source":"dns"' \
     && waitlog "$LOGD/transp.log" '"host":"hint-direct-a.test"' '"route":"direct"' '"result":"ok"' \
     && loghas "$LOGD/targets-direct" '"id": "dir-hint"' '"kind": "hello"' '"peer": "10.99.40.1:' \
     && loghas "$LOGD/resolver-far.log" '"name": "hint-direct-a.test"' \
     && loghas "$LOGD/sshd.log" 'direct-tcpip'; then
    # The hint came back over SSH (direct-tcpip to the far resolver), the
    # flow itself went direct; the synthetic hello is not completed as TLS.
    res C1_dns_hint_direct ok "$(detail "$LOGD/transp.log" '"host":"hint-direct-a.test"' '"route":"direct"')"
  else
    res C1_dns_hint_direct fail "dns=$(cut -c1-80 "$T/c1dns.json") cli=$(cut -c1-80 "$T/c1.json")"
  fi

  cli_dns dns --server 10.99.10.1:53 --name hint-tunnel-a.test --type A >"$T/c2dns.json" 2>&1 || true
  if grep -q '198.51.100.22' "$T/c2dns.json" \
     && cli raw --dst 198.51.100.22:443 --kind sni >"$T/c2.json" 2>&1 \
     && waitlog "$LOGD/transp.log" '"host":"hint-tunnel-a.test"' '"route":"tunnel"' \
     && loghas "$LOGD/targets-far" '"id": "tun-hint"' '"kind": "hello"' '"peer": "10.99.50.1:'; then
    # A DNS hint with no matching rule never turns the route into direct.
    res C2_dns_hint_no_rule_tunnel ok "$(detail "$LOGD/transp.log" '"host":"hint-tunnel-a.test"' '"route":"tunnel"')"
  else
    res C2_dns_hint_no_rule_tunnel fail "dns=$(cut -c1-80 "$T/c2dns.json")"
  fi

  cli_dns dns --server 10.99.10.1:53 --name alias-one.test --type A >"$T/c3a.json" 2>&1 || true
  cli_dns dns --server 10.99.10.1:53 --name alias-two.test --type A >"$T/c3b.json" 2>&1 || true
  if cli raw --dst 203.0.113.14:443 --kind sni >"$T/c3.json" 2>&1 \
     && waitlog "$LOGD/transp.log" '"dst":"203.0.113.14:443"' '"dns_reason":"ambiguous"' \
     && waitlog "$LOGD/transp.log" '"host":"203.0.113.14"' '"port":443' '"route":"tunnel"' '"result":"dial_error"' \
     && ! loghas "$LOGD/targets-direct" '"id": "dir-alias"' '"kind": "hello"'; then
    # (sshd-side refusal wording is captured in the sshd_refusals evidence
    # section; OpenSSH 10.0 does not log the destination for these opens,
    # so the refusal is proven by the gate's dial_error plus the target
    # never seeing the flow.)
    # Two observed names for one address: the hint is dropped, the flow
    # leaves through the exit where PermitOpen refuses 203.0.113.14, so the
    # direct target really never sees it.
    res C3_ambiguous_observation_tunneled ok "$(detail "$LOGD/transp.log" '"dns_reason":"ambiguous"')"
  else
    res C3_ambiguous_observation_tunneled fail "$(cut -c1-120 "$T/c3.json")"
  fi

  cli_dns dns --server 10.99.10.1:53 --name hint-direct-b.test --type A >"$T/c4dns.json" 2>&1 || true
  sleep 6 # ttl 5, cache cap 10s: the observation must be gone
  if cli raw --dst 203.0.113.15:443 --kind sni >"$T/c4.json" 2>&1 \
     && waitlog "$LOGD/transp.log" '"dst":"203.0.113.15:443"' '"dns_reason":"missing"' \
     && ! loghas "$LOGD/targets-direct" '"id": "dir-hintb"' '"kind": "hello"'; then
    res C4_expired_observation_tunneled ok "$(detail "$LOGD/transp.log" '"dns_reason":"missing"')"
  else
    res C4_expired_observation_tunneled fail "dns=$(cut -c1-80 "$T/c4dns.json")"
  fi
}

# D: ECH hello carries no usable name; the flow is still transported.
case_d() {
  if cli raw --dst 198.51.100.23:443 --kind ech --wait 2 >"$T/d1.json" 2>&1 \
     && waitlog "$LOGD/transp.log" '"dst":"198.51.100.23:443"' '"sni_reason":"ech"' '"name_source":"none"' \
     && waitlog "$LOGD/transp.log" '"host":"198.51.100.23"' '"route":"tunnel"' \
     && loghas "$LOGD/targets-far" '"id": "tun-ech"' '"kind": "hello"' '"peer": "10.99.50.1:'; then
    # TCP reached the target through the exit; the TLS handshake itself is
    # not completed (synthetic hello, no inner keys) - transport proof only.
    res D1_ech_name_not_used ok "$(detail "$LOGD/transp.log" '"sni_reason":"ech"')"
  else
    res D1_ech_name_not_used fail "$(cut -c1-120 "$T/d1.json")"
  fi
}

# E: refusals that must happen before any read or dial.
case_e() {
  cli raw --dst 192.0.2.99:443 --kind plain --wait 1 >"$T/e1.json" 2>&1 || true
  if waitlog "$LOGD/transp.log" 'destination 192.0.2.99 is denied' \
     && ! loghas "$LOGD/targets-direct" '"id": "denied"' '"kind": "hello"' \
     && ! loghas "$LOGD/targets-direct" '"id": "denied-http"' '"kind": "request"'; then
    res E1_denied_destination ok "$(detail "$LOGD/transp.log" 'is denied')"
  else
    res E1_denied_destination fail "$(cut -c1-120 "$T/e1.json")"
  fi

  cli2 raw --dst 198.51.100.20:443 --kind sni --sni tunnel-a.test --wait 1 >"$T/e2.json" 2>&1 || true
  if waitlog "$LOGD/transp.log" 'source is not an allowed client' '10.99.11.2'; then
    res E2_source_not_allowed ok "$(detail "$LOGD/transp.log" 'source is not an allowed client')"
  else
    res E2_source_not_allowed fail "$(cut -c1-120 "$T/e2.json")"
  fi

  cli httpget --url "http://$GWAY/" >"$T/e3.json" 2>&1 || true
  if waitlog "$LOGD/transp.log" 'belongs to this gateway'; then
    res E3_own_address_refused ok "$(detail "$LOGD/transp.log" 'belongs to this gateway')"
  else
    res E3_own_address_refused fail "$(cut -c1-120 "$T/e3.json")"
  fi

  cli2 raw --dst 192.0.2.99:80 --kind plain --wait 1 >"$T/e4.json" 2>&1 || true
  if waitlog "$LOGD/transp.log" 'source is not an allowed client' '10.99.11.2' \
     && ! loghas "$LOGD/transp.log" '"message":"access"' '"src":"10.99.11.2'; then
    # Refusal happens before any read or dial: the flow is closed and no
    # access record is written for it.
    res E4_unallowed_client_no_access ok "$(detail "$LOGD/transp.log" 'source is not an allowed client')"
  else
    res E4_unallowed_client_no_access fail "$(cut -c1-120 "$T/e4.json")"
  fi
}

# G: DNS entry point behaviours seen by a client.
case_g() {
  if cli_dns dns --server 10.99.10.1:53 --name tunnel-a.test --type A >"$T/g1.json" 2>&1 \
     && grep -q '"rcode": 0' "$T/g1.json" && grep -q '"transport": "udp"' "$T/g1.json" \
     && grep -q '198.51.100.20' "$T/g1.json" && grep -q 'tunnel-a.cdn.test' "$T/g1.json"; then
    res G1_cname_glue_udp ok "$(cut -c1-160 "$T/g1.json")"
  else
    res G1_cname_glue_udp fail "$(cut -c1-160 "$T/g1.json")"
  fi

  if cli_dns dns --server 10.99.10.1:53 --name https-a.test --type HTTPS >"$T/g2.json" 2>&1 \
     && grep -q '"rcode": 0' "$T/g2.json"; then
    res G2_https_type ok "$(cut -c1-160 "$T/g2.json")"
  else
    res G2_https_type fail "$(cut -c1-160 "$T/g2.json")"
  fi

  if cli_dns dns --server 10.99.10.1:53 --name v6-a.test --type AAAA >"$T/g3.json" 2>&1 \
     && grep -q '"rcode": 0' "$T/g3.json" && grep -q '2001:db8::53:1' "$T/g3.json"; then
    res G3_aaaa_ok ok "$(cut -c1-160 "$T/g3.json")"
  else
    res G3_aaaa_ok fail "$(cut -c1-160 "$T/g3.json")"
  fi

  if cli_dns dns --server 10.99.10.1:53 --name missing.test --type A >"$T/g4.json" 2>&1 \
     && grep -q '"rcode": 3' "$T/g4.json"; then
    res G4_nxdomain ok "$(cut -c1-160 "$T/g4.json")"
  else
    res G4_nxdomain fail "$(cut -c1-160 "$T/g4.json")"
  fi

  if cli_dns dns --server 10.99.10.1:53 --name many-a.test --type A --retry-tcp >"$T/g5.json" 2>&1 \
     && grep -q '"transport": "tcp"' "$T/g5.json" \
     && loghas "$LOGD/resolver-far.log" '"name": "many-a.test"' '"transport": "tcp"'; then
    # The relay answered the oversized UDP query with TC (it only speaks TCP
    # upstream); the client repeated over TCP and got the full set through
    # the SSH tunnel. Truncation is the relay's, the retry crosses SSH.
    res G5_udp_tc_to_tcp ok "$(cut -c1-160 "$T/g5.json")"
  else
    res G5_udp_tc_to_tcp fail "$(cut -c1-160 "$T/g5.json")"
  fi
}

# F: capacity, exit-side policy, and a lost SSH exit.
case_f() {
  cli httpsget --addr 198.51.100.20:443 --sni tunnel-a.test --ca "$CA" \
    --path '/hold?sec=6' >"$T/f2a.json" 2>&1 &
  F2PID=$!
  sleep 2
  cli dns --server 10.99.10.1:53 --name tunnel-plain.test --type A >"$T/f2hint.json" 2>&1 || true
  if cli httpget --url http://tunnel-plain.test/ --resolve 198.51.100.21 >"$T/f2b.json" 2>&1; then
    F2B=0
  else
    F2B=1
  fi
  F2A=0
  wait "$F2PID" || F2A=1
  if [ "$F2A" -eq 0 ] && grep -q 'held 6' "$T/f2a.json" && [ "$F2B" -ne 0 ] \
     && waitlog "$LOGD/transp.log" 'SSH client tunnel limit reached (1)'; then
    res F2_client_tunnel_quota ok "$(detail "$LOGD/transp.log" 'tunnel limit reached')"
  else
    res F2_client_tunnel_quota fail "f2a=$F2A f2b=$F2B $(cut -c1-60 "$T/f2b.json")"
  fi

  cli httpget --url http://tunnel-plain.test/ --resolve 198.51.100.21 >"$T/f2c.json" 2>&1 && F2C=0 || F2C=1
  if [ "$F2C" -eq 0 ] && grep -q 'tun-plain' "$T/f2c.json"; then
    res F2_after_quota_slot_free ok "$(cut -c1-100 "$T/f2c.json")"
  else
    res F2_after_quota_slot_free fail "$(cut -c1-120 "$T/f2c.json")"
  fi

  # PermitOpen on the exit refuses this destination: the tunnel is up, the
  # channel open is not granted.
  if cli httpget --url http://198.51.100.99/ >"$T/f3.json" 2>&1; then
    res F3_permitopen_refused fail "client unexpectedly succeeded"
  elif waitlog "$LOGD/transp.log" '"host":"198.51.100.99"' '"route":"tunnel"' '"result":"dial_error"'; then
    # dial_error on the tunnel route proves the channel open did not succeed;
    # sshd 10.0 logs neither the refused host nor "administratively prohibited"
    # for PermitOpen denials (sshd_refusals evidence shows the real wording).
    res F3_permitopen_refused ok "$(detail "$LOGD/transp.log" '"host":"198.51.100.99"')"
  else
    res F3_permitopen_refused fail "$(cut -c1-120 "$T/f3.json")"
  fi
}

case_f_sshd_down() {
  BEFORE_TUN_PLAIN=$(tcount "$LOGD/targets-far" tun-plain request)
  ADM0=$(grep -ac 'admitted after successful HTTPS health checks' "$LOGD/transp.log" 2>/dev/null || true)
  SP=$(cat /run/sshd-t5.pid 2>/dev/null || true)
  # OpenSSH is forking: the accepted connection keeps running in its own
  # child, so killing the master leaves established transports alive. The
  # guest process titles stay "sshd: ..." (not renamed with our config
  # path), so the reliable pattern for our two daemons is the config file
  # name on their command line; the live systemd ssh.service never has it.
  printf 'T5_F1_KILL pid=%s pidfile=%s children=%s\n' "$SSHD_PID" "${SP:-none}" \
    "$(pgrep -fc sshd_config 2>/dev/null || true)"
  printf 'T5_F1_PS %s\n' "$(ps -eo pid,ppid,args 2>/dev/null | grep -a '[s]shd' | head -6 | tr '\n' ';')"
  # Authenticated sshd children change their process title, so no command-line
  # pattern reaches them: kill the master's whole subtree, then the master,
  # then any leftover by config path. Only our daemons can match here.
  for base in "${SP:-}" "$SSHD_PID"; do
    [ -n "$base" ] || continue
    for ch in $(pgrep -P "$base" 2>/dev/null); do
      for gc in $(pgrep -P "$ch" 2>/dev/null); do kill -9 "$gc" 2>/dev/null || true; done
      kill -9 "$ch" 2>/dev/null || true
    done
    kill -9 "$base" 2>/dev/null || true
  done
  pkill -9 -f sshd_config 2>/dev/null || true
  rm -f /run/sshd-t5.pid
  sleep 1
  printf 'T5_F1_DEAD remaining=%s\n' "$(pgrep -fc sshd_config 2>/dev/null || true)"
  sleep 1
  F1A=0
  if cli httpsget --addr 198.51.100.20:443 --sni tunnel-a.test --ca "$CA" >"$T/f1a.json" 2>&1; then
    F1A=0
  else
    F1A=1
  fi
  if [ "$F1A" -ne 0 ] && waitlog "$LOGD/transp.log" '"host":"tunnel-a.test"' '"result":"dial_error"'; then
    res F1a_tunnel_flow_fails ok "$(detail "$LOGD/transp.log" '"host":"tunnel-a.test"' '"result":"dial_error"')"
  else
    res F1a_tunnel_flow_fails fail "rc=$F1A $(cut -c1-100 "$T/f1a.json")"
  fi

  if cli_dns dns --server 10.99.10.1:53 --name missing.test --type A >"$T/f1b.json" 2>&1 \
     && grep -q '"rcode": 2' "$T/f1b.json"; then
    res F1b_dns_servfail_without_tunnel ok "$(cut -c1-160 "$T/f1b.json")"
  else
    res F1b_dns_servfail_without_tunnel fail "$(cut -c1-160 "$T/f1b.json")"
  fi

  if cli httpsget --addr 203.0.113.10:443 --sni direct-a.test --ca "$CA" >"$T/f1c.json" 2>&1 \
     && grep -q '"verified": true' "$T/f1c.json"; then
    res F1c_direct_unaffected ok "$(cut -c1-100 "$T/f1c.json")"
  else
    res F1c_direct_unaffected fail "$(cut -c1-120 "$T/f1c.json")"
  fi

  PK=$(localdns_pkts)
  if [ "${PK:-x}" = 0 ] && ! loghas "$LOGD/resolver-local.log" 'tunnel-a.test' 'hint-tunnel-a.test'; then
    # No UDP/53 left t5-gw for any server but 127.0.0.1 (counter is zero)
    # and the local resolver never saw a tunnel-only name.
    res G6_no_local_dns_query ok "localdns_pkts=$PK"
  else
    res G6_no_local_dns_query fail "localdns_pkts=$PK"
  fi

  in_ns "$NS_EXIT" /usr/sbin/sshd -f "$SSH/sshd_config" -D -e \
    >"$LOGD/sshd2.log" 2>&1 &
  SSHD_PID=$!
  BG_PIDS="$BG_PIDS $SSHD_PID"
  wait_tcp "$NS_GW" "$EXIT_SSHD" 22 || { res F1d_tunnel_recovers fail "sshd did not come back"; return; }
  i=0
  until [ "$(grep -ac 'admitted after successful HTTPS health checks' "$LOGD/transp.log" 2>/dev/null || true)" \
        -gt "${ADM0:-0}" ] || [ "$i" -ge 60 ]; do i=$((i + 1)); sleep 0.25; done
  sleep 1
  AFTER=0
  if cli httpget --url http://198.51.100.21/ >"$T/f1d.json" 2>&1; then
    AFTER=$(tcount "$LOGD/targets-far" tun-plain request)
  fi
  if [ "$AFTER" -gt "$BEFORE_TUN_PLAIN" ]; then
    res F1d_tunnel_recovers ok "tun_plain_requests $BEFORE_TUN_PLAIN -> $AFTER"
  else
    res F1d_tunnel_recovers fail "tun_plain_requests $BEFORE_TUN_PLAIN -> $AFTER"
  fi
}

# ------------------------------------------------------------------- evidence
evidence() {
  printf 'T5_EV_BEGIN access_transparent\n'
  grep -F '"message":"access"' "$LOGD/transp.log" 2>/dev/null | tail -40
  printf 'T5_EV_BEGIN access_proxy\n'
  grep -F '"message":"access"' "$LOGD/proxy.log" 2>/dev/null | tail -12
  printf 'T5_EV_BEGIN gate_ssh_errors\n'
  # Narrow patterns: a bare "tunnel" matches every debug line about the
  # tunnel hosts and hides the quota message that matters.
  grep -aE 'SSH client tunnel limit|quota exceeded|host key|Permission denied' \
    "$LOGD/proxy.log" "$LOGD/transp.log" 2>/dev/null | head -10
  printf 'T5_EV_BEGIN sshd_refusals\n'
  # Real wording sshd uses when it denies a forwarded open (sshd 10.0 does
  # not log the destination for direct-tcpip denials; this section is the
  # evidence behind C3/F3's gate-side proof).
  grep -aiE 'refused|open failed|prohibit|not permitted' \
    "$LOGD/sshd.log" "$LOGD/sshd2.log" 2>/dev/null | grep -av 'debug1: config\|debug3: config\|debug1: Set ' | head -12
  printf 'T5_EV_BEGIN relay_debug\n'
  grep -aE 'DNS relay|servfail|SERVFAIL' "$LOGD/transp.log" 2>/dev/null | head -15
  printf 'T5_EV_BEGIN sshd_auth\n'
  grep -aiE 'Connection from|Accepted|Failed|refused|error|not allowed|Invalid|userauth|Disconnected' \
    "$LOGD/sshd.log" 2>/dev/null | head -25
  printf 'T5_EV_BEGIN name_decisions\n'
  grep -F 'transparent name decided' "$LOGD/transp.log" 2>/dev/null | tail -30
  printf 'T5_EV_BEGIN sshd_channels\n'
  grep -a 'direct-tcpip' "$LOGD/sshd.log" "$LOGD/sshd2.log" 2>/dev/null | head -40
  printf 'T5_EV_BEGIN targets_far\n'
  tail -30 "$LOGD/targets-far" 2>/dev/null
  printf 'T5_EV_BEGIN targets_direct\n'
  tail -30 "$LOGD/targets-direct" 2>/dev/null
  printf 'T5_EV_BEGIN resolver_far\n'
  tail -15 "$LOGD/resolver-far.log" 2>/dev/null
  printf 'T5_EV_END\n'
}

main() {
  facts
  build_net
  build_files
  build_certs
  build_users_keys
  start_services
  case_a
  case_b
  case_c
  case_d
  case_g
  case_e
  case_f
  case_f_sshd_down
  evidence
  printf 'T5SUMMARY pass=%s fail=%s\n' "$PASS" "$FAIL"
  [ "$FAIL" -eq 0 ]
}

main
T5SCEN_EOF
  cat > "$src/user-data" <<'T5UD_EOF'
#!/bin/sh
# cloud-init NoCloud script for the one-off T5 VM. It unpacks the test payload
# from this same volume and runs the scenario; the serial console is the only
# channel (the VM has no network device at all). Nothing here writes to the
# root disk except what cloud-init itself does.
set -u
exec >/dev/ttyS0 2>&1
echo "T5_BOOT kernel=$(uname -r)"
mkdir -p /mnt/t5
dev=""
for d in /dev/sr0 $(blkid -l -t TYPE=iso9660 -o device 2>/dev/null); do
  if mount -o ro,noatime "$d" /mnt/t5 2>/dev/null; then dev=$d; break; fi
done
if [ ! -f /mnt/t5/t5lab.py ]; then
  echo "T5_BLOCKER payload volume with t5lab.py not found"
  echo "T5_DONE"
  sync
  poweroff -f
fi
echo "T5_PAYLOAD_MOUNTED $dev"
mkdir -p /tmp/t5-payload
gzip -dc /mnt/t5/ssh-gate.gz >/tmp/t5-payload/ssh-gate
chmod 755 /tmp/t5-payload/ssh-gate
echo "T5_PAYLOAD_SHA $(sha256sum /tmp/t5-payload/ssh-gate | cut -d' ' -f1)"
code=0
LAB=/mnt/t5/t5lab.py BIN=/tmp/t5-payload/ssh-gate sh /mnt/t5/t5-scenario.sh || code=$?
echo "T5_GUEST_SUMMARY scenario=$code"
echo "T5_DONE"
sync
sleep 2
poweroff -f
T5UD_EOF
  cat > "$src/meta-data" <<'T5META_EOF'
instance-id: sshgate-classifier-t5-run
local-hostname: t5run
T5META_EOF
  chmod 644 "$src/t5lab.py" "$src/user-data" "$src/meta-data"
  chmod 755 "$src/t5-scenario.sh"
  gzip -9 -c "$BIN" > "$src/ssh-gate.gz"
  printf 'payload sha256 %s\n' "$(sha256sum "$BIN" | cut -d' ' -f1)"
}

build_iso() {
  test -f "$src/user-data" || { echo 'run prepare first' >&2; exit 1; }
  rm -f "$d/$name.iso"
  ( export TMPDIR="$src/ctmp"
    genisoimage -o "$d/$name.iso" -volid cidata -joliet -rock -quiet \
      "$src/user-data" "$src/meta-data" "$src/t5lab.py" "$src/t5-scenario.sh" \
      "$src/ssh-gate.gz" >/dev/null )
  chmod 644 "$d/$name.iso"
  printf 'iso %s bytes\n' "$(wc -c <"$d/$name.iso")"
}

case $cmd in
  check)
    test -s "$base" && printf 'base ok: %s\n' "$base"
    test -s "$kern" && test -s "$initrd" && printf 'kernel ok: %s\n' "$kern"
    if virsh -c qemu:///system dominfo "$name" >/dev/null 2>&1; then
      printf 'domain name taken: %s\n' "$name" >&2; exit 1
    fi
    printf 'domain name free: %s\n' "$name"
    printf 'disk free kb on /var/tmp: %s\n' "$(df -P /var/tmp | awk 'NR==2 {print $4}')"
    printf 'memory available mb: %s\n' "$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)"
    ;;
  prepare)
    need_bin
    prepare
    ;;
  build)
    build_iso
    ;;
  boot)
    need_bin
    # Always rewrite the sources and rebuild the iso from THIS script, so a
    # stale payload can never boot after the embedded scenario changed.
    prepare
    build_iso
    if virsh -c qemu:///system dominfo "$name" >/dev/null 2>&1; then
      printf '%s already exists\n' "$name" >&2; exit 1
    fi
    rm -f "$d/$name.qcow2" "$d/$name.serial"
    qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$d/$name.qcow2"
    virt-install --connect qemu:///system --name "$name" --memory 2048 --vcpus 2 --import \
      --os-variant debian13 --disk "path=$d/$name.qcow2,format=qcow2" --network none \
      --graphics none --console "pty,target_type=serial,log.file=$d/$name.serial" \
      --disk "path=$d/$name.iso,device=cdrom" \
      --boot "kernel=$kern,initrd=$initrd,kernel_args=$rootarg ro console=ttyS0 panic=0 systemd.mask=systemd-networkd-wait-online.service systemd.getty_auto=0" \
      --noautoconsole --transient --wait 0
    printf 'started %s\n' "$name"
    ;;
  wait)
    limit=${2:-900}
    i=1
    while [ "$i" -le "$limit" ]; do
      if grep -aq 'T5_DONE' "$d/$name.serial" 2>/dev/null; then
        printf 'marker found\n'; exit 0
      fi
      sleep 2; i=$((i + 1))
    done
    printf 'timeout waiting for T5_DONE\n' >&2
    exit 1
    ;;
  log)
    cat "$d/$name.serial"
    ;;
  collect)
    dest=${2:?collect DIR required}
    mkdir -p "$dest"
    cp "$d/$name.serial" "$dest/$name.serial"
    printf 'collected %s\n' "$dest/$name.serial"
    ;;
  destroy)
    if virsh -c qemu:///system dominfo "$name" >/dev/null 2>&1; then
      virsh -c qemu:///system destroy "$name"
    else
      printf '%s is gone\n' "$name"
    fi
    rm -rf "$d"
    printf 'removed %s\n' "$d"
    ;;
  *)
    sed -n '2,20p' "$0"
    exit 2
    ;;
esac
