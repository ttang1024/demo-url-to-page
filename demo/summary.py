"""Every number in the video, from the cached capture.   python -m demo.summary [--script]

build/capture/capture.json + dom.json -> build/capture/summary.json. With --script, script.tmpl.md -> script.md with the
numbers filled in ([[name]] slots). Nothing here touches the network.
"""
import json
import re
import statistics
import sys
from pathlib import Path

from demo.tiny_html import count, depth

ROOT = Path(__file__).resolve().parents[1]
CAP = ROOT / "build" / "capture"


def css_rules(html):
    """The page's one <style> block as (selector, [(property, value)]) rules. Enough for this page, not a CSS parser."""
    css = re.search(r"<style>(.*?)</style>", html, re.S)[1]
    out = []
    for sel, body in re.findall(r"([^{}]+)\{([^}]*)\}", css):
        decls = [tuple(x.strip() for x in d.split(":", 1)) for d in body.split(";") if ":" in d]
        out.append((sel.strip(), decls))
    return out


def layout(rules, vw=1920, vh=1080, font=16):
    """Worked example: where the body box lands in a 1920x1080 window, from the page's own CSS (content-box sizing)."""
    body = dict(next(d for s, d in rules if s == "body"))
    em = lambda v: float(v[:-2]) * font
    assert body["max-width"] == "26em" and body["padding"] == "25vh 2em 2em" and body["margin"] == "auto"
    content = em("26em")
    side = em("2em")
    top = float(body["padding"].split()[0][:-2]) * vh / 100
    width = content + 2 * side
    return {"vw": vw, "vh": vh, "font": font, "content": round(content), "side": round(side), "top": round(top), "width": round(width),
            "x": round((vw - width) / 2)}


def summarize():
    d = json.loads((CAP / "capture.json").read_text())
    dom = json.loads((CAP / "dom.json").read_text())
    html = (CAP / "example.html").read_text()
    med = d["median"]
    walks = d["dns_walk"]
    hops = [{"asked": walks[0][i]["asked"].rstrip("."), "ms": statistics.median(w[i]["ms"] for w in walks),
             **{k: walks[0][i][k] for k in ("zone", "ns", "answer", "ttl") if k in walks[0][i]}} for i in range(len(walks[0]))]
    for w in walks:                                       # the three walks agree on every referral
        assert [h.get("zone") for h in w] == [h.get("zone") for h in walks[0]]
    walk_total = statistics.median(sum(h["ms"] for h in w) for w in walks)
    cn = lambda s: re.search(r"CN=([^,]+)", s)[1].strip()
    chain = [{"name": cn(c["subject"]), "by": cn(c["issuer"]), "until": c["valid"].split("NotAfter:")[1].strip()} for c in d["chain"]]
    from datetime import datetime
    nb, na = (datetime.strptime(" ".join(x.split()[:4]), "%b %d %H:%M:%S %Y") for x in re.findall(r"Not(?:Before|After): ([^;]+)", d["chain"][0]["valid"]))
    cert_days = round((na - nb).total_seconds() / 86400)
    rules = css_rules(html)
    hdr = {k: v for k, v in d["example"]["headers"].items() if k != "cf-ray"}   # cf-ray names the nearest data centre: not shown
    out = {
        "date": d["date"], "host": d["host"], "n": d["n"], "med": med,
        "runs": d["runs"], "tcp_runs": sorted(r["tcp"] for r in d["runs"]),
        "ip": d["example"]["ip"], "tls_version": d["example"]["tls_version"].replace("v", " "), "cipher": d["example"]["cipher"],
        "status": d["example"]["status"], "headers": hdr, "request": d["example"]["request"].split("\r\n")[:5],
        "body_bytes": d["example"]["body_bytes"], "codes": d["status"],
        "hops": hops, "walk_total": walk_total, "n_walks": len(walks), "chain": chain,
        "h2": d["h2"]["http_version"], "alt_svc": d["h2"]["alt_svc"], "h3_age": int(re.search(r"ma=(\d+)", d["h2"]["alt_svc"])[1]),
        "cache_age": int(hdr["age"]), "cdn": hdr["cf-cache-status"],
        "tokens": dom["tokens"], "tree": dom["tree"], "nodes": count(dom["tree"]) - 1, "depth": depth(dom["tree"]) - 1,
        "css": rules, "layout": layout(rules),
        "warm_x": round(med["total"] / med["warm_total"], 1), "dns_x": round(walk_total / med["dns"]),
        "cert_days": cert_days, "trust": d["trust"], "walk_vs_total": round(walk_total / med["total"], 2),
        "handshakes": round(med["tcp"] + med["tls"], 1),
    }
    out["fmt"] = {k: ms(v) for k, v in med.items()} | {"walk": ms(walk_total), "hops": [ms(h["ms"]) for h in hops]}
    (CAP / "summary.json").write_text(json.dumps(out, indent=1))
    return out


def ms(v):
    """How a time is said and shown: one decimal below 10 ms (none if it's whole), else rounded half up."""
    if v < 10:
        return f"{v:.0f}" if abs(v - round(v)) < 0.05 else f"{v:.1f}"
    return str(int(v + 0.5))


def script(s):
    m, h = s["med"], s["hops"]
    slots = {
        "total": ms(m["total"]), "dns": ms(m["dns"]), "tcp": ms(m["tcp"]), "tls": ms(m["tls"]), "ttfb": ms(m["ttfb"]), "warm": ms(m["warm_total"]),
        "root": ms(h[0]["ms"]), "com": ms(h[1]["ms"]), "auth": ms(h[2]["ms"]), "walk": ms(s["walk_total"]), "ncom": str(len(h[0]["ns"])),
        "ttl_ref": str(h[0]["ttl"] // 86400), "ttl_a": str(h[2]["ttl"] // 60), "ip": s["ip"].replace(".", " dot "),
        "bytes": str(s["body_bytes"]), "ntok": str(len(s["tokens"])), "nodes": str(s["nodes"]), "hours": str(round(s["cache_age"] / 3600, 1)),
        "warm_x": str(round(s["warm_x"])), "dns_x": str(s["dns_x"]), "tcp_lo": ms(s["tcp_runs"][0]), "tcp_hi": ms(s["tcp_runs"][-1]),
        "rest_tls": ms(m["tls"] - m["tcp"]), "days": str(s["cert_days"]), "top": str(s["layout"]["top"]), "cw": str(s["layout"]["content"]),
    }
    assert 3.5 < s["walk_vs_total"] < 4 and s["n"] == 7 and s["codes"]["/this-page-does-not-exist"] == 404   # "almost four times", "seven times"
    text = re.sub(r"\[\[(\w+)\]\]", lambda x: slots[x[1]], (ROOT / "script.tmpl.md").read_text())
    (ROOT / "script.md").write_text(text)


if __name__ == "__main__":
    s = summarize()
    if "--script" in sys.argv:
        script(s)
    print(json.dumps({k: s[k] for k in ("med", "walk_total", "layout", "nodes", "depth", "codes", "warm_x", "dns_x")}, indent=1))
