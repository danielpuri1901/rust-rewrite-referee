"""Timing workloads for h11 0.16.0.

The base exchange is upstream's own benchmark
(bench/benchmarks/benchmarks.py, time_server_basic_get_with_realistic_headers):
a server connection reads a realistic GET request and sends a 1000-byte
response. Inputs come from seeded generators around that exchange.

The size scales the input: the number of request headers, the number of body
bytes, or the number of pipelined requests. `make` builds plain bytes without
the library; `run` never changes its input. Each run builds new Connection
objects, so a repeated call cannot reuse earlier work.
"""
import h11

SIZES = {"S": 1, "M": 16, "L": 256}

UPSTREAM_REQUEST_HEADERS = [
    (b"Host", b"example.com"),
    (b"User-Agent", b"Mozilla/5.0 (X11; Linux x86_64; rv:45.0) Gecko/20100101 Firefox/45.0"),
    (b"Accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    (b"Accept-Language", b"en-US,en;q=0.5"),
    (b"Accept-Encoding", b"gzip, deflate, br"),
    (b"DNT", b"1"),
    (b"Cookie", b"ID=" + b"A" * 203),
    (b"Connection", b"keep-alive"),
]
UPSTREAM_RESPONSE_HEADERS = [
    (b"Cache-Control", b"private, max-age=0"),
    (b"Content-Encoding", b"gzip"),
    (b"Content-Type", b"text/html; charset=UTF-8"),
    (b"Date", b"Fri, 20 May 2016 09:23:41 GMT"),
    (b"Expires", b"-1"),
    (b"Server", b"gws"),
    (b"X-Frame-Options", b"SAMEORIGIN"),
    (b"X-XSS-Protection", b"1; mode=block"),
    (b"Content-Length", b"1000"),
]
ALNUM = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
VALUE_CHARS = ALNUM + b" ,;=/-_.:()"
TABLES = {chars: bytes(chars[i % len(chars)] for i in range(256)) for chars in (ALNUM, VALUE_CHARS)}

# Fresh inputs per size for the referee's wall-clock check: about 0.3 to 0.8 s of
# original run time per workload at each size, and a few seconds of `make`.
WALL_COUNTS = {"S": 10000, "M": 3000, "L": 200}


def word(rng, chars, low, high):
    return rng.randbytes(rng.randint(low, high)).translate(TABLES[chars])


def request_bytes(rng, extra_headers):
    target = b"/" + word(rng, ALNUM, 0, 24)
    lines = [b"GET " + target + b" HTTP/1.1"]
    lines += [name + b": " + value for name, value in UPSTREAM_REQUEST_HEADERS]
    for _ in range(extra_headers):
        value = word(rng, VALUE_CHARS, 1, 60).strip(b" ") or b"v"
        lines.append(b"X-" + word(rng, ALNUM, 1, 16) + b": " + value)
    return b"\r\n".join(lines) + b"\r\n\r\n"


def serve(conn, body, out):
    """Upstream's response: nine headers, then a 1000-byte body."""
    out.append(conn.send(h11.Response(status_code=200, headers=UPSTREAM_RESPONSE_HEADERS)))
    out.append(conn.send(h11.Data(data=body)))
    out.append(conn.send(h11.EndOfMessage()))


def drain(conn, out):
    while True:
        event = conn.next_event()
        out.append(event)
        if event is h11.NEED_DATA or event is h11.PAUSED:
            return event


# ---------------------------------------------------------------- request_headers
# One request with 8 * size extra headers, then upstream's response.

def make_request_headers(rng, size):
    return request_bytes(rng, 8 * size), word(rng, ALNUM, 1000, 1000)


def run_request_headers(data):
    raw, body = data
    conn = h11.Connection(h11.SERVER, max_incomplete_event_size=1 << 30)
    conn.receive_data(raw)
    out = []
    drain(conn, out)
    serve(conn, body, out)
    out.append(conn.states)
    return out


# ---------------------------------------------------------------- chunked_body
# A client uploads 512 * size body bytes in chunks of 1 to 512 bytes with
# chunked encoding; the server reads them in 4096-byte receives, as from a socket.

def make_chunked_body(rng, size):
    total = 512 * size
    pieces = []
    while total > 0:
        n = min(total, rng.randint(1, 512))
        pieces.append(rng.randbytes(n))
        total -= n
    return pieces


def run_chunked_body(pieces):
    client = h11.Connection(h11.CLIENT)
    server = h11.Connection(h11.SERVER)
    wire = [client.send(h11.Request(method=b"POST", target=b"/upload", headers=[
        (b"Host", b"example.com"), (b"Transfer-Encoding", b"chunked"), (b"Content-Type", b"application/octet-stream")]))]
    for piece in pieces:
        wire.append(client.send(h11.Data(data=piece)))
    wire.append(client.send(h11.EndOfMessage(headers=[(b"X-Checksum", b"none")])))
    stream = b"".join(wire)
    out = []
    for start in range(0, len(stream), 4096):
        server.receive_data(stream[start:start + 4096])
        drain(server, out)
    total = sum(len(e.data) for e in out if type(e) is h11.Data)
    return [len(stream), total, len(out), out[0], out[-2], server.states, client.states]


# ---------------------------------------------------------------- pipelined
# size / 4 pipelined requests (at least one) arrive in one buffer; the server answers each one.

def make_pipelined(rng, size):
    count = max(1, size // 4)
    return b"".join(request_bytes(rng, rng.randint(0, 4)) for _ in range(count)), word(rng, ALNUM, 1000, 1000)


def run_pipelined(data):
    raw, body = data
    conn = h11.Connection(h11.SERVER)
    conn.receive_data(raw)
    out = []
    while True:
        last = drain(conn, out)
        if conn.their_state is not h11.DONE:
            break
        serve(conn, body, out)
        conn.start_next_cycle()
        if last is h11.NEED_DATA and not conn.trailing_data[0]:
            break
    out.append(conn.states)
    return out


WORKLOADS = {
    "request_headers": (make_request_headers, run_request_headers),
    "chunked_body": (make_chunked_body, run_chunked_body),
    "pipelined": (make_pipelined, run_pipelined),
}
