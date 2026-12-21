# demo-url-to-page

Code for the video **"What Really Happens When You Type a URL"** on [A Bit Wiser](https://www.youtube.com/@ABitWiserDev).

You type example.com and press enter. 96 milliseconds later, the first byte of the page arrives. What happened in between? Every step in this video was measured on one laptop (2026-12-18): the DNS lookup, the TCP handshake, the TLS handshake, the HTTP request, and the HTML turned into a tree.

## Run

Python 3.10+. From the repository root:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest demo/tests
python -m demo.<module>
```

| file | what it is |
|---|---|
| `demo/capture.py` | Real measurements for the video. Run once:  python -m demo.capture   -> build/capture/capture.json |
| `demo/summary.py` | Every number in the video, from the cached capture.   python -m demo.summary [--script] |
| `demo/tiny_html.py` | Bytes of HTML -> tokens -> a DOM tree, with the standard library's tokenizer. For the browser chapter. |

Results are measured on one machine; your numbers will differ.
