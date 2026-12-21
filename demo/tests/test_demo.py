"""Offline tests: a local HTTPS-free server for the body reader, the HTML tree, and the DNS referral walk against a fake server."""
import socket
import threading

import dns.message
import dns.rrset

from demo.capture import read_body, walk_dns
from demo.tiny_html import count, depth, parse


def test_content_length_and_leftover():
    assert read_body({"content-length": "5"}, b"helloNEXT", lambda: b"") == (b"hello", b"NEXT")


def test_chunked_split_across_reads():
    parts = iter([b"llo\r\n6\r\n wo", b"rld\r\n0\r\n\r\n"])
    assert read_body({"transfer-encoding": "chunked"}, b"5\r\nhe", lambda: next(parts)) == (b"hello world", b"")


def test_chunk_extension_and_hex_size():
    body, rest = read_body({"transfer-encoding": "chunked"}, b"a;x=1\r\n0123456789\r\n0\r\n\r\n", lambda: b"")
    assert body == b"0123456789" and rest == b""


def test_no_length_is_refused():
    try:
        read_body({}, b"abc", lambda: b"")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_tree_nesting_void_and_text():
    root, tokens = parse("<!doctype html><html><head><meta charset=utf-8><title>T</title></head><body><p>Hi <a href=x>there</a></p></body></html>")
    html = root["children"][0]
    assert html["tag"] == "html" and [c["tag"] for c in html["children"]] == ["head", "body"]
    head = html["children"][0]
    assert [c["tag"] for c in head["children"]] == ["meta", "title"]          # meta is void: title is its sibling, not its child
    p = html["children"][1]["children"][0]
    assert [c.get("text", c["tag"]) for c in p["children"]] == ["Hi", "a"]
    assert tokens[0] == ("doctype", "doctype html")
    assert count(root) - 1 == 10 and depth(root) - 1 == 5


def test_unclosed_tags_are_forgiven():
    root, _ = parse("<div><p>one<p>two</div><span>x</span>")
    assert [c["tag"] for c in root["children"]] == ["div", "span"]


def fake_dns(answers):
    """A tiny UDP DNS server on 127.0.0.1 that answers from a dict: {queried server port: function(query) -> response}."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def serve():
        for _ in range(len(answers)):
            data, addr = s.recvfrom(4096)
            q = dns.message.from_wire(data)
            s.sendto(answers.pop(0)(q).to_wire(), addr)
    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()


def test_walk_follows_referral_then_answer(monkeypatch):
    def referral(q):
        r = dns.message.make_response(q)
        r.authority.append(dns.rrset.from_text("example.com.", 3600, "IN", "NS", "ns1.example.com."))
        r.additional.append(dns.rrset.from_text("ns1.example.com.", 3600, "IN", "A", "127.0.0.1"))
        return r

    def answer(q):
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text("example.com.", 300, "IN", "A", "192.0.2.7"))
        return r
    host, port = fake_dns([referral, answer])
    import dns.query
    real = dns.query.udp
    monkeypatch.setattr(dns.query, "udp", lambda q, where, timeout=3: real(q, where, timeout=timeout, port=port))
    hops = walk_dns("example.com", ("fake-root", host))
    assert hops[0]["zone"] == "example.com." and hops[0]["ns"] == ["ns1.example.com."]
    assert hops[1]["asked"] == "ns1.example.com." and hops[1]["answer"] == ["192.0.2.7"] and hops[1]["ttl"] == 300


def test_walk_query_does_not_ask_for_recursion(monkeypatch):
    seen = []

    def answer(q):
        seen.append(q.flags & dns.flags.RD)
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text("example.com.", 300, "IN", "A", "192.0.2.7"))
        return r
    host, port = fake_dns([answer])
    import dns.flags
    import dns.query
    real = dns.query.udp
    monkeypatch.setattr(dns.query, "udp", lambda q, where, timeout=3: real(q, where, timeout=timeout, port=port))
    walk_dns("example.com", ("fake", host))
    assert seen == [0]
