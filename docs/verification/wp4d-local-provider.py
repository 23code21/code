"""A local stand-in for a remote, metered provider.

The point of this file is to let the CREDIT path be exercised end to
end without a cloud provider: a real remote endpoint costs money and
needs a key, and a loopback endpoint is deliberately NOT metered
(local inference is free, and the metering says so).

So this server is bound to one of the machine's own non-loopback
addresses and reached through that address. The metering classifies the
run by the URL, sees a non-loopback endpoint, and treats the call as
the REMOTE, billable call it is pretending to be - which is exactly
the path a real provider takes.

What is genuinely exercised: the token accounting, the price table, the
hold, the settlement, the evidence artifact, the history and the
verifier.

What is NOT exercised: a real provider's authentication, transport and
error handling. Those are the cloud's job, and they are not what this
subsystem is being tested for.

The wire shape is the OpenAI-compatible streaming shape the fabric's
adapter expects: `data: {json}` lines and a final `data: [DONE]`.
"""

import http.server
import json
import socketserver
import sys

# Token counts the fake provider "used". They are the numbers the
# metering will price, so they are deliberately non-zero and not
# round: a run that consumed nothing would prove nothing.
PROMPT_TOKENS = 1200
COMPLETION_TOKENS = 350

CHUNKS = [
    {
        "choices": [
            {
                "delta": {"content": "Hallo aus dem lokalen Test-Provider."},
                "finish_reason": None,
            }
        ]
    },
    {
        "choices": [
            {
                "delta": {"content": " Die Abrechnung laeuft ueber die gewoehnliche Strecke."},
                "finish_reason": None,
            }
        ]
    },
    {
        "choices": [{"delta": {}, "finish_reason": "stop"}],
        "usage": {
            "prompt_tokens": PROMPT_TOKENS,
            "completion_tokens": COMPLETION_TOKENS,
            "total_tokens": PROMPT_TOKENS + COMPLETION_TOKENS,
            "prompt_tokens_details": {"cached_tokens": 0},
        },
    },
]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):  # noqa: N802 (http.server's naming)
        length = int(self.headers.get("content-length", 0))
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        for chunk in CHUNKS:
            payload = b"data: " + json.dumps(chunk).encode("utf-8") + b"\n\n"
            self.wfile.write(b"%x\r\n" % len(payload) + payload + b"\r\n")
            self.wfile.flush()

        done = b"data: [DONE]\n\n"
        self.wfile.write(b"%x\r\n" % len(done) + done + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def log_message(self, *args):
        pass  # quiet: the transcript is the evidence, not the server


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    host = sys.argv[1]
    port = int(sys.argv[2])
    with Server((host, port), Handler) as httpd:
        httpd.serve_forever()
