"""Web UI for the WhatsApp Scam Classifier (standard library only).

Run:
    python app.py            # serves on http://127.0.0.1:8020
    python app.py --port 8080

Everything runs locally; nothing you paste is sent anywhere. All
demo messages are fictional DEMO data — no real company, bank,
person or organisation is named as a scammer. This tool is
rule-based heuristics only: it cannot guarantee a message is safe,
and a LIKELY LEGIT verdict is not proof that a message is genuine.
"""

from __future__ import annotations

import argparse
import html
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from checker import DEMO_MESSAGES, classify

FORM_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>WhatsApp Scam Classifier (DEMO)</title>
<style>
body {{ font-family: sans-serif; max-width: 860px; margin: 2em auto; padding: 0 1em; }}
label {{ display: block; margin-top: 1em; font-weight: bold; }}
textarea {{ width: 100%; min-height: 7em; padding: 0.5em; margin-top: 0.25em; }}
button {{ margin-top: 1em; padding: 0.6em 1.2em; font-size: 1em; }}
li {{ margin-bottom: 0.5em; }}
.demo {{ background: #fff3cd; border: 1px solid #e6c200; padding: 0.75em; }}
.verdict {{ font-weight: bold; font-size: 1.2em; }}
.scam {{ color: #b3261e; }}
.likely-scam {{ color: #9a6700; }}
.unclear {{ color: #6a5acd; }}
.likely-legit {{ color: #1a7f37; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 1em; }}
th, td {{ border: 1px solid #ccc; padding: 0.4em 0.6em; text-align: left; vertical-align: top; }}
blockquote {{ background: #f6f6f6; border-left: 4px solid #ccc; margin: 1em 0; padding: 0.5em 1em; }}
</style></head>
<body>
<h1>WhatsApp Scam Classifier</h1>
<p>Scam messages arrive daily — "you won", "investment doubling",
fake job offers — and people forward them to family. Paste a
message below and get a verdict with the trick explained, so you
can decide before you reply, click or pay. Everything runs on this
computer — nothing you paste leaves it.</p>
<p class="demo"><b>DEMO DATA WARNING:</b> the example messages are
fictional, invented for demonstration only. No real company, bank,
person or organisation is named as a scammer. This tool is
rule-based heuristics only: it <b>cannot</b> guarantee a message is
safe, and a LIKELY LEGIT verdict is <b>not</b> proof that a message
is genuine. Scammers change their wording constantly.</p>
<form method="post" action="/">
  <label>Paste the WhatsApp message
    <textarea name="message">{message}</textarea></label>
  <button type="submit">Check this message</button>
</form>
<h2>Try a DEMO example</h2>
<ul>{demo_links}</ul>
{result}
</body></html>
"""

RESULT_HTML = """<hr>
<h2>Verdict: <span class="verdict {css}">{verdict}</span>
— {score}/100</h2>
<blockquote>{message}</blockquote>
{findings}
<h2>What to do</h2>
<ul>{advice}</ul>
"""

FINDINGS_HTML = """<h3>Patterns found</h3>
<table>
<tr><th>Pattern</th><th>Points</th><th>What it means</th></tr>
{rows}
</table>
"""

ROW_HTML = """<tr><td>{check}</td><td>{points}</td><td>{detail}</td></tr>
"""

VERDICT_CSS = {
    "SCAM": "scam",
    "LIKELY SCAM": "likely-scam",
    "UNCLEAR": "unclear",
    "LIKELY LEGIT": "likely-legit",
}


def _render_result(report) -> str:
    if report.findings:
        rows = "".join(
            ROW_HTML.format(
                check=html.escape(f.check),
                points=f.points,
                detail=html.escape(f.detail),
            )
            for f in report.findings
        )
        findings = FINDINGS_HTML.format(rows=rows)
    else:
        findings = "<p>No scam patterns found in this message.</p>"
    advice = "".join(
        f"<li>{html.escape(a)}</li>" for a in report.advice
    )
    return RESULT_HTML.format(
        verdict=html.escape(report.verdict),
        css=VERDICT_CSS[report.verdict],
        score=report.score,
        message=html.escape(report.message),
        findings=findings,
        advice=advice,
    )


def _demo_links() -> str:
    items = []
    for index, demo in enumerate(DEMO_MESSAGES):
        items.append(
            f'<li><a href="/?example={index}">'
            f"{html.escape(demo['label'])}</a> "
            f"(expected: {html.escape(demo['expected_verdict'])})</li>"
        )
    return "\n".join(items)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, message: str = "", result: str = "") -> str:
        return FORM_HTML.format(
            message=html.escape(message),
            demo_links=_demo_links(),
            result=result,
        )

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        message = ""
        result = ""
        if "example" in query:
            try:
                index = int(query["example"][0])
                demo = DEMO_MESSAGES[index]
            except (ValueError, IndexError):
                demo = None
            if demo is not None:
                message = demo["message"]
                result = _render_result(classify(message))
        self._send(self._page(message=message, result=result))

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        length = int(self.headers.get("Content-Length", 0))
        fields = urllib.parse.parse_qs(
            self.rfile.read(length).decode("utf-8", "replace"))
        message = fields.get("message", [""])[0].strip()
        if not message:
            result = ("<hr><p><b>Nothing to check:</b> paste a message "
                      "first.</p>")
        else:
            result = _render_result(classify(message))
        self._send(self._page(message=message, result=result))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="WhatsApp Scam Classifier web UI")
    parser.add_argument("--port", type=int, default=8020)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Serving on http://{args.host}:{args.port} — press Ctrl+C to stop")
    server.serve_forever()


if __name__ == "__main__":
    main()
