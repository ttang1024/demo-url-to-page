"""Real measurements for the video. Run once:  python -m demo.capture   -> build/capture/capture.json

Everything here talks only to public infrastructure (root and .com name servers, example.com's name servers, example.com itself)
and to a local server on 127.0.0.1. Nothing about this computer or its owner is sent or saved, except timings.
"""
import json
import re
import socket
import ssl
import statistics
import subprocess
import time
from datetime import date
from pathlib import Path

import dns.message
import dns.query
import dns.rdatatype

CAP = Path(__file__).resolve().parents[1] / "build" / "capture"
HOST = "example.com"
ROOT = ("a.root-servers.net", "198.41.0.4")


def ms(t0, t1):
    return round((t1 - t0) * 1000, 1)


def walk_dns(name=HOST, start=ROOT):
    """Iterative lookup, the way a resolver does it: ask a root server, follow the referrals. One row per hop."""
    hops, server = [], start
    for _ in range(6):
        q = dns.message.make_query(name, dns.rdatatype.A)
        q.flags &= ~dns.flags.RD                       # "don't look it up for me, just tell me who knows"
        t0 = time.perf_counter()
        r = dns.query.udp(q, server[1], timeout=3)
        t1 = time.perf_counter()
        row = {"asked": server[0], "ms": ms(t0, t1)}
        a = [rr for rrset in r.answer for rr in rrset if rr.rdtype == dns.rdatatype.A]
        if a:
            row |= {"answer": sorted(x.address for x in a), "ttl": r.answer[0].ttl}
            hops.append(row)
            return hops
        ns = [(rrset.name.to_text(), rr.target.to_text(), rrset.ttl) for rrset in r.authority for rr in rrset if rr.rdtype == dns.rdatatype.NS]
        glue = {rrset.name.to_text(): rr.address for rrset in r.additional for rr in rrset if rr.rdtype == dns.rdatatype.A}
        row |= {"zone": ns[0][0], "ns": sorted({n for _, n, _ in ns}), "ttl": ns[0][2]}
        hops.append(row)
        pick = next((n for _, n, _ in sorted(ns, key=lambda x: x[1]) if n in glue), None)
        server = (pick, glue[pick]) if pick else (ns[0][1], socket.gethostbyname(ns[0][1].rstrip(".")))
    raise RuntimeError("no answer after 6 hops")


def phases(host=HOST, path="/"):
    """One cold HTTPS request with every phase timed, then a second request on the same connection (warm)."""
    t0 = time.perf_counter()
    infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    t1 = time.perf_counter()
    ip = infos[0][4][0]
    sock = socket.create_connection((ip, 443), timeout=10)
    t2 = time.perf_counter()
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    tls = ctx.wrap_socket(sock, server_hostname=host)
    t3 = time.perf_counter()
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: demo-url-to-page\r\nAccept: text/html\r\nConnection: keep-alive\r\n\r\n"

    def fetch():
        a = time.perf_counter()
        tls.sendall(req.encode())
        buf = tls.recv(65536)
        b = time.perf_counter()
        while b"\r\n\r\n" not in buf:
            buf += tls.recv(65536)
        head, rest = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        hdr = {k.lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
        body, rest = read_body(hdr, rest, lambda: tls.recv(65536))
        assert not rest, "bytes left after the response"
        c = time.perf_counter()
        return a, b, c, lines, hdr, body
    a, b, c, lines, hdr, body = fetch()
    a2, b2, c2, *_ = fetch()
    warm = {"warm_ttfb": ms(a2, b2), "warm_total": ms(a2, c2)}
    out = {"ip": ip, "dns": ms(t0, t1), "tcp": ms(t1, t2), "tls": ms(t2, t3), "ttfb": ms(a, b), "download": ms(b, c), "total": ms(t0, c),
           **warm, "tls_version": tls.version(), "cipher": tls.cipher()[0], "status": lines[0], "headers": hdr,
           "body_bytes": len(body), "request": req}
    tls.close()
    return out, body.decode("utf-8", "replace")


def read_body(hdr, rest, more):
    """The body of one HTTP/1.1 response: Content-Length or chunked. Returns (body, bytes that belong to what comes next)."""
    if "content-length" in hdr:
        n = int(hdr["content-length"])
        while len(rest) < n:
            rest += more()
        return rest[:n], rest[n:]
    if hdr.get("transfer-encoding", "").lower() == "chunked":
        body = b""
        while True:
            while b"\r\n" not in rest:
                rest += more()
            size_line, rest = rest.split(b"\r\n", 1)
            n = int(size_line.split(b";")[0], 16)
            while len(rest) < n + 2:
                rest += more()
            body, rest = body + rest[:n], rest[n + 2:]
            if n == 0:
                return body, rest
    raise ValueError("no length: can't tell where the body ends")


def cert_chain(host=HOST):
    r = subprocess.run(["openssl", "s_client", "-connect", f"{host}:443", "-servername", host, "-showcerts"], input="", capture_output=True, text=True, timeout=20)
    chain = []
    for l in r.stdout.splitlines():
        l = l.strip()
        m = re.match(r"^\d+ s:(.*)$", l)
        if m:
            chain.append({"subject": m[1].strip()})
        elif l.startswith("i:") and chain:
            chain[-1]["issuer"] = l[2:].strip()
        elif l.startswith("v:") and chain:
            chain[-1]["valid"] = l[2:].strip()
    return chain


def curl_h2(host=HOST):
    r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-D", "-", "-w", "%{http_version}", f"https://{host}/"], capture_output=True, text=True, timeout=20)
    *head, version = r.stdout.rsplit("\n", 1)
    return {"http_version": version.strip(), "alt_svc": next((l.split(":", 1)[1].strip() for l in head[0].splitlines() if l.lower().startswith("alt-svc")), None)}


def resolver_cache(host=HOST):
    """The system resolver, asked twice in a row: the second answer comes from a cache."""
    out = []
    for _ in range(2):
        t0 = time.perf_counter()
        socket.getaddrinfo(host, 443, socket.AF_INET)
        out.append(ms(t0, time.perf_counter()))
    return out


def status_codes(host=HOST):
    """Status lines for a page that exists and one that doesn't (curl, HTTP/2)."""
    out = {}
    for path in ("/", "/this-page-does-not-exist"):
        r = subprocess.run(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", f"https://{host}{path}"], capture_output=True, text=True, timeout=20)
        out[path] = int(r.stdout)
    return out


def trust_store(names):
    """Is each certificate name in macOS's built-in root store? (security find-certificate; reads a local file)"""
    ks = "/System/Library/Keychains/SystemRootCertificates.keychain"
    return {n: "labl" in subprocess.run(["security", "find-certificate", "-a", "-c", n, ks], capture_output=True, text=True).stdout for n in names}


def extra():
    """Added after the first capture, merged into it: the main measurements are not re-run."""
    data = json.loads((CAP / "capture.json").read_text())
    data["status"] = status_codes()
    cn = lambda x: re.search(r"CN=([^,]+)", x)[1].strip()
    data["trust"] = trust_store([cn(c["subject"]) for c in data["chain"]] + [cn(data["chain"][-1]["issuer"])])
    (CAP / "capture.json").write_text(json.dumps(data, indent=1))
    print(data["status"], data["trust"])


def main(n=7):
    CAP.mkdir(parents=True, exist_ok=True)
    runs, page = [], None
    for i in range(n):
        r, page = phases()
        runs.append(r)
        time.sleep(1)
    med = {k: statistics.median(r[k] for r in runs) for k in ("dns", "tcp", "tls", "ttfb", "download", "total", "warm_ttfb", "warm_total")}
    data = {"date": date.today().isoformat(), "host": HOST, "n": n, "median": med, "runs": [{k: r[k] for k in med} for r in runs],
            "example": {k: v for k, v in runs[-1].items() if k not in med}, "dns_walk": [walk_dns() for _ in range(3)],
            "chain": cert_chain(), "h2": curl_h2(), "cache": resolver_cache()}
    (CAP / "capture.json").write_text(json.dumps(data, indent=1))
    (CAP / "example.html").write_text(page)
    print(json.dumps({k: data[k] for k in ("median", "dns_walk", "chain", "h2", "cache")}, indent=1)[:3500])


if __name__ == "__main__":
    import sys
    extra() if "--extra" in sys.argv else main()
