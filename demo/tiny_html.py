"""Bytes of HTML -> tokens -> a DOM tree, with the standard library's tokenizer. For the browser chapter.

    python -m demo.tiny_html   -> build/capture/dom.json (the tree of example.com's page, as captured)
"""
import json
from html.parser import HTMLParser
from pathlib import Path

CAP = Path(__file__).resolve().parents[1] / "build" / "capture"
VOID = {"meta", "link", "br", "img", "input", "hr", "source", "area", "base", "col", "embed", "track", "wbr"}


class Builder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = {"tag": "#document", "children": []}
        self.stack = [self.root]
        self.tokens = []

    def handle_starttag(self, tag, attrs):
        self.tokens.append(("start", tag))
        node = {"tag": tag, "attrs": dict(attrs), "children": []}
        self.stack[-1]["children"].append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_endtag(self, tag):
        self.tokens.append(("end", tag))
        for i in range(len(self.stack) - 1, 0, -1):           # close up to the matching tag, like a forgiving browser
            if self.stack[i]["tag"] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if data.strip():
            self.tokens.append(("text", data.strip()))
            parent = self.stack[-1]
            parent["children"].append({"tag": "#text", "text": data.strip()})

    def handle_decl(self, decl):
        self.tokens.append(("doctype", decl))


def parse(html):
    b = Builder()
    b.feed(html)
    b.close()
    return b.root, b.tokens


def count(node):
    return 1 + sum(count(c) for c in node.get("children", []))


def depth(node):
    return 1 + max((depth(c) for c in node.get("children", [])), default=0)


def main():
    html = (CAP / "example.html").read_text()
    root, tokens = parse(html)
    out = {"bytes": len(html.encode()), "tokens": tokens, "tree": root, "nodes": count(root) - 1, "depth": depth(root) - 1}
    (CAP / "dom.json").write_text(json.dumps(out, indent=1))
    print(out["bytes"], "bytes,", len(tokens), "tokens,", out["nodes"], "nodes, depth", out["depth"])
    for t in tokens:
        print("  ", t[0], (t[1] if len(str(t[1])) < 70 else str(t[1])[:67] + "..."))


if __name__ == "__main__":
    main()
