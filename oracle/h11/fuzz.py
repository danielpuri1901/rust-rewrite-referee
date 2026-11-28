"""Differential fuzz for h11 0.16.0.

gen(rng) builds one case without touching the library. run(case) executes it
against whatever `h11` is installed and returns plain data: every event with
all its fields and value types, every byte string sent, the connection states
after every step, and the class and error_status_hint of every error.
Exception messages are not recorded inside steps; the referee treats a
message-only difference as soft, and so does this file.

Only argument types that the documented signatures accept are passed.
Unusual bytes are built with bytes literals, never with string escapes.
"""
import random as _random

# ------------------------------------------------------------------ pools

LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
TCHAR = "!#$%&'*+-.^_`|~" + LETTERS
ODD_BYTES = [0x00, 0x01, 0x09, 0x0A, 0x0D, 0x20, 0x21, 0x22, 0x2C, 0x3A, 0x3B, 0x7F, 0x80, 0xFF, 0x61, 0x30]

METHODS = [b"GET", b"GET", b"GET", b"POST", b"POST", b"PUT", b"HEAD", b"HEAD", b"CONNECT", b"OPTIONS",
           b"DELETE", b"get", b"M-SEARCH", b"PROPFIND", b"G(T", b"G T", b"", b"G\x00T", b"GE\x80T"]
TARGETS = [b"/", b"/", b"/index.html", b"/a?b=c&d=e", b"*", b"http://example.com/x?y", b"example.com:443",
           b"/%20x", b"/\x80", b"/a\x7fb", b"", b"/a b", b"/~!$&'()*+,;=:@"]
VERSIONS = [b"1.1"] * 6 + [b"1.0", b"1.0", b"2.0", b"0.9", b"1", b"11", b"", b"9.9", b"x.y"]
REASONS = [b"OK", b"", b"Not Found", b"Switching Protocols", b"a\tb", b"\x80\xff", b"x y  z", b" lead", b"t\x00"]

NAMES = [b"Host", b"host", b"HOST", b"Content-Length", b"content-length", b"Transfer-Encoding", b"transfer-encoding",
         b"Connection", b"Upgrade", b"Expect", b"X-Foo", b"Accept", b"User-Agent", b"Set-Cookie", b"X-a_b.c~d",
         b"Bad Name", b"", b"a:b", b"\xe9t\xe9", b"X\x00Y", b"!#$%&'*+-.^_`|~", b"Keep-Alive"]
VALUES = [b"example.com", b"", b"keep-alive", b"close", b"Close", b"upgrade, close", b"keep-alive, close",
          b"100-continue", b"100-Continue", b"foo, 100-continue", b"websocket", b"h2c", b"chunked", b"Chunked",
          b"gzip", b"chunked, gzip", b"10", b"0", b" 3", b"3 ", b"1, 1", b"1,2", b"-1", b"0x10",
          b"12345678901234567890", b"123456789012345678901", b"00000000000000000007", b"a\tb", b"a  b",
          b" lead", b"trail ", b"a\x00b", b"a\rb", b"a\nb", b"\x80\xff obs", b"text/html; q=0.9", b",,a,,", b"x" * 40]


def pick(rng, pool, junk=0.0):
    if rng.random() < junk:
        return bytes(rng.choice(ODD_BYTES) for _ in range(rng.randint(0, 4)))
    return rng.choice(pool)


def as_type(rng, value, allow_str=True):
    """Return value as bytes, or as an ASCII-or-not str, or tagged bytearray / memoryview."""
    r = rng.random()
    if allow_str and r < 0.25:
        try:
            return value.decode("ascii")
        except UnicodeDecodeError:
            return value.decode("latin-1")  # non-ASCII str: bytesify raises
    if r < 0.30:
        return ["bytearray", value]
    if r < 0.33:
        return ["memoryview", value]
    return value


def rand_bytes(rng, n):
    if rng.random() < 0.7:
        return bytes(rng.choice(b"abcxyz0123 \r\n") for _ in range(n))
    return bytes(rng.randrange(256) for _ in range(n))


def header_list(rng, junk=0.1, kinds=None):
    out = []
    for _ in range(rng.randint(0, 5)):
        name = pick(rng, NAMES, junk)
        value = pick(rng, VALUES, junk)
        out.append([name, value])
    for name, value in kinds or []:
        out.insert(rng.randint(0, len(out)), [name, value])
    return out


def typed_headers(rng, pairs):
    return [[as_type(rng, n), as_type(rng, v)] for n, v in pairs]


# ------------------------------------------------------------------ event specs

def request_spec(rng, legal=0.8):
    good = rng.random() < legal
    method = rng.choice([b"GET", b"POST", b"HEAD", b"HEAD", b"PUT", b"CONNECT", b"OPTIONS"]) if good else pick(rng, METHODS, 0.1)
    target = rng.choice([b"/", b"/x?y=1", b"example.com:443", b"*"]) if good else pick(rng, TARGETS, 0.1)
    version = b"1.1" if good or rng.random() < 0.5 else pick(rng, VERSIONS)
    extra = []
    if good:
        extra.append([b"Host", rng.choice([b"example.com", b"a"])])
    plan = rng.random()
    body = []
    if plan < 0.3:
        n = rng.randint(0, 12)
        extra.append([b"Content-Length", str(n).encode()])
        body = split_len(rng, n, jitter=not good)
    elif plan < 0.55:
        extra.append([b"Transfer-Encoding", b"chunked"])
        body = [rand_bytes(rng, rng.randint(0, 6)) for _ in range(rng.randint(0, 3))]
    if rng.random() < 0.15:
        extra.append([b"Expect", b"100-continue"])
    if rng.random() < 0.15:
        extra.append([b"Connection", rng.choice([b"close", b"keep-alive", b"Upgrade"])])
    if rng.random() < 0.12:
        extra.append([b"Upgrade", b"websocket"])
    headers = header_list(rng, 0.05, extra) if not good else extra + (header_list(rng, 0.0) if rng.random() < 0.3 else [])
    if good:
        headers = [h for h in headers if h[0].lower() not in (b"host", b"content-length", b"transfer-encoding") or h in extra]
    spec = ["Request", as_type(rng, method), as_type(rng, target), typed_headers(rng, headers)]
    spec.append(as_type(rng, version) if version != b"1.1" or rng.random() < 0.3 else None)
    return spec, body


def split_len(rng, n, jitter=False):
    if jitter and rng.random() < 0.5:
        n = max(0, n + rng.choice([-2, -1, 1, 3]))
    out = []
    while n > 0:
        k = rng.randint(1, n)
        out.append(rand_bytes(rng, k))
        n -= k
    if rng.random() < 0.2:
        out.insert(rng.randint(0, len(out)), b"")
    return out


def response_spec(rng, informational=False, legal=0.8):
    good = rng.random() < legal
    if informational:
        status = rng.choice([100, 101, 102, 199]) if good else rng.choice([99, 200, 100, 0, -1, 101])
    else:
        status = rng.choice([200, 200, 201, 204, 304, 404, 500, 999]) if good else rng.choice([199, 1000, 200, 100, 0, 5000])
    reason = rng.choice([b"OK", b"", b"Whatever"]) if good else pick(rng, REASONS)
    version = None if good or rng.random() < 0.5 else pick(rng, VERSIONS)
    extra = []
    plan = rng.random()
    body = []
    if not informational:
        if plan < 0.35:
            n = rng.randint(0, 12)
            extra.append([b"Content-Length", str(n).encode()])
            body = split_len(rng, n, jitter=not good)
        elif plan < 0.5:
            extra.append([b"Transfer-Encoding", b"chunked"])
            body = [rand_bytes(rng, rng.randint(0, 6)) for _ in range(rng.randint(0, 3))]
        else:
            body = [rand_bytes(rng, rng.randint(0, 6)) for _ in range(rng.randint(0, 3))]
        if rng.random() < 0.15:
            extra.append([b"Connection", rng.choice([b"close", b"keep-alive", b"Upgrade, Keep-Alive"])])
    elif status == 101 and rng.random() < 0.7:
        extra.append([b"Upgrade", b"websocket"])
    headers = extra + (header_list(rng, 0.05) if not good or rng.random() < 0.2 else [])
    kind = "InformationalResponse" if informational else "Response"
    spec = [kind, status, typed_headers(rng, headers), as_type(rng, reason), as_type(rng, version) if version is not None else None]
    return spec, body


def eom_spec(rng):
    r = rng.random()
    if r < 0.75:
        return ["EndOfMessage", None]
    if r < 0.85:
        return ["EndOfMessage", []]
    return ["EndOfMessage", typed_headers(rng, header_list(rng, 0.05) or [[b"X-Trailer", b"v"]])]


def data_spec(rng, payload):
    return ["Data", as_type(rng, payload, allow_str=False), rng.random() < 0.1, rng.random() < 0.1]


def random_spec(rng):
    r = rng.random()
    if r < 0.25:
        return request_spec(rng, 0.5)[0]
    if r < 0.45:
        return response_spec(rng, False, 0.5)[0]
    if r < 0.55:
        return response_spec(rng, True, 0.5)[0]
    if r < 0.75:
        return data_spec(rng, rand_bytes(rng, rng.randint(0, 8)))
    if r < 0.9:
        return eom_spec(rng)
    return ["ConnectionClosed"]


# ------------------------------------------------------------------ raw wire text

def raw_header_lines(rng, eol, framing):
    lines = []
    pairs = header_list(rng, 0.03) if rng.random() < 0.6 else []
    pairs = [p for p in pairs if p[0].lower() not in (b"content-length", b"transfer-encoding")] + framing
    rng.shuffle(pairs)
    for name, value in pairs:
        style = rng.random()
        if style < 0.75:
            line = name + b": " + value
        elif style < 0.83:
            line = name + b":" + value
        elif style < 0.88:
            line = name + b":\t " + value + b" \t"
        elif style < 0.91:
            line = name + b" : " + value
        elif style < 0.94:
            line = name + value
        else:
            line = name + b": " + value + eol + rng.choice([b" ", b"\t", b"  \t"]) + rng.choice([b"folded", b"", b"x y"])
        lines.append(line)
    if rng.random() < 0.04:
        lines.insert(0, b" leading-continuation")
    return b"".join(line + eol for line in lines) + eol


def chunked_body(rng, eol):
    out = b""
    for _ in range(rng.randint(0, 4)):
        n = rng.randint(1, 24)
        size = format(n, rng.choice(["x", "X"])).encode()
        if rng.random() < 0.08:
            size = b"0" * rng.randint(1, 19) + size
        if rng.random() < 0.03:
            size = rng.choice([b"FFFFFFFFFFFFFFFFFFFF", b"100000000000000000000", b"g", b"", b"-1", b" 1"])
        ext = rng.choice([b"", b"", b"", b";a=b", b";x", b'; n="v;w"', b"  ", b"\t", b" ;q"])
        footer = b"\r\n" if rng.random() < 0.92 else rng.choice([b"\n", b"xx", b"\r", b"", b"\r\r\n"])
        out += size + ext + rng.choice([b"\r\n"] * 12 + [b"\n"]) + rand_bytes(rng, n) + footer
    out += rng.choice([b"0", b"0", b"000", b"0;ext=1"]) + b"\r\n"
    for _ in range(rng.randint(0, 2) if rng.random() < 0.3 else 0):
        out += rng.choice([b"X-Trailer: v", b"Expires: never", b"bad trailer", b" fold"]) + eol
    return out + eol


def long_digits(rng):
    """Content-Length values around the 20-digit limit."""
    n = rng.choice([19, 20, 20, 21, 21, 22])
    digits = b"0" * (n - 2) + str(rng.randint(10, 40)).encode()
    if rng.random() < 0.3:
        digits = digits + b", " + digits
    return digits


def framing_and_body(rng, eol, allow_none_body=True):
    r = rng.random()
    if r < 0.35:
        n = rng.randint(0, 30)
        value = str(n).encode()
        if rng.random() < 0.06:
            value = long_digits(rng)
            n = int(value.split(b",")[0])
        elif rng.random() < 0.15:
            value = rng.choice([b" " + value + b" ", value + b", " + value, value + b",9", b"-1", b"0x10",
                                b"0" * (20 - len(value)) + value, b"0" * (21 - len(value)) + value, b"", b"1 2"])
        framing = [[b"Content-Length", value]]
        if rng.random() < 0.05:
            framing.append([b"Content-Length", rng.choice([value, str(n + 1).encode()])])
        if rng.random() < 0.05:
            framing.append([b"Transfer-Encoding", b"chunked"])
        k = n if rng.random() < 0.85 else max(0, n + rng.choice([-3, -1, 1, 5]))
        return framing, rand_bytes(rng, k)
    if r < 0.65:
        te = rng.choice([b"chunked"] * 8 + [b"Chunked", b"CHUNKED", b"gzip", b"chunked, gzip", b"gzip, chunked", b" chunked"])
        framing = [[b"Transfer-Encoding", te]]
        if rng.random() < 0.05:
            framing.append([b"Transfer-Encoding", b"chunked"])
        if rng.random() < 0.08:
            framing.append([b"Content-Length", b"5"])
        return framing, chunked_body(rng, eol)
    if allow_none_body or rng.random() < 0.5:
        return [], b""
    return [], rand_bytes(rng, rng.randint(1, 20))


def raw_request(rng):
    eol = b"\r\n" if rng.random() < 0.88 else b"\n"
    good = rng.random() < 0.75
    method = rng.choice([b"GET", b"GET", b"POST", b"HEAD", b"PUT", b"CONNECT", b"OPTIONS"]) if good else pick(rng, METHODS, 0.1)
    target = rng.choice([b"/", b"/a?b=c", b"example.com:443", b"*"]) if good else pick(rng, TARGETS, 0.1)
    version = b"HTTP/1.1" if good and rng.random() < 0.8 else b"HTTP/" + pick(rng, VERSIONS)
    if not good and rng.random() < 0.2:
        version = rng.choice([b"http/1.1", b"HTTP/1.1 ", b"HTTP 1.1", b"HTTP/1.1\x00"])
    sep = b" " if good or rng.random() < 0.7 else rng.choice([b"  ", b"\t", b""])
    line = method + sep + target + b" " + version
    framing, body = framing_and_body(rng, eol)
    extra = []
    if rng.random() < 0.85:
        extra.append([b"Host", b"example.com"])
    if rng.random() < 0.05:
        extra.append([b"Host", b"other"])
    if rng.random() < 0.12:
        extra.append([b"Expect", rng.choice([b"100-continue", b"100-Continue"])])
    if rng.random() < 0.15:
        extra.append([b"Connection", rng.choice([b"close", b"keep-alive", b"Upgrade", b"Keep-Alive, Close"])])
    if rng.random() < 0.1:
        extra.append([b"Upgrade", b"websocket"])
    head = line + eol + raw_header_lines(rng, eol, framing + extra)
    if rng.random() < 0.04:
        head = rng.choice([b"\r\n", b"\n"]) + head
    return head + body


def raw_response(rng, bodiless=False):
    eol = b"\r\n" if rng.random() < 0.88 else b"\n"
    out = b""
    for _ in range(rng.randint(0, 2) if rng.random() < 0.25 else 0):
        code = rng.choice([b"100", b"102", b"103", b"199"])
        out += b"HTTP/1.1 " + code + b" Continue" + eol + raw_header_lines(rng, eol, [])
    good = rng.random() < 0.75
    code = rng.choice([b"200", b"200", b"201", b"204", b"304", b"404", b"500", b"101", b"299"]) if good else \
        rng.choice([b"099", b"1000", b"20", b"2x0", b"999", b"100", b"000", b" 200"])
    version = b"HTTP/1.1" if good and rng.random() < 0.8 else b"HTTP/" + pick(rng, VERSIONS)
    reason = rng.random()
    if reason < 0.7:
        line = version + b" " + code + b" " + pick(rng, REASONS)
    elif reason < 0.85:
        line = version + b" " + code
    else:
        line = version + b" " + code + b" "
    framing, body = framing_and_body(rng, eol, allow_none_body=False)
    if bodiless and rng.random() < 0.85:
        body = b""  # the answer to HEAD has framing headers but no body
    extra = []
    if rng.random() < 0.15:
        extra.append([b"Connection", rng.choice([b"close", b"keep-alive", b"upgrade"])])
    if code == b"101" and rng.random() < 0.7:
        extra.append([b"Upgrade", b"websocket"])
    return out + line + eol + raw_header_lines(rng, eol, framing + extra) + body


def mutate(rng, data):
    data = bytearray(data)
    for _ in range(rng.randint(1, 3)):
        r = rng.random()
        if not data:
            data += bytes([rng.choice(ODD_BYTES)])
        elif r < 0.35:
            data[rng.randrange(len(data))] = rng.choice(ODD_BYTES)
        elif r < 0.55:
            del data[rng.randrange(len(data))]
        elif r < 0.75:
            data.insert(rng.randrange(len(data) + 1), rng.choice(ODD_BYTES))
        elif r < 0.85:
            i = rng.randrange(len(data))
            data[i:i] = data[i:i + rng.randint(1, 8)]
        else:
            # make a line end bare LF, or a bare CR
            i = data.find(b"\r\n", rng.randrange(len(data)))
            if i >= 0:
                data[i:i + 2] = rng.choice([b"\n", b"\r", b"\n\r"])
    return bytes(data)


def splits(rng, total):
    r = rng.random()
    if r < 0.2:
        return [total + 1]
    if r < 0.35 and total < 400:
        return [1]
    if r < 0.75:
        return [rng.randint(1, 12) for _ in range(rng.randint(1, 6))]
    return [rng.randint(1, 120) for _ in range(rng.randint(1, 4))]


def huge_head(rng, request):
    first = b"GET / HTTP/1.1\r\nHost: a\r\n" if request else b"HTTP/1.1 200 OK\r\n"
    target = rng.randint(16300, 17600)
    filler = b"X-Big: " + b"a" * (target - len(first) - 9) + b"\r\n"
    return first + filler + (b"\r\n" if rng.random() < 0.5 else b"")


def big_splits(rng):
    return [16000] + [rng.randint(1, 16) for _ in range(rng.randint(3, 8))]


# ------------------------------------------------------------------ case generators

def gen_event(rng):
    r = rng.random()
    if r < 0.3:
        spec = request_spec(rng, 0.4)[0]
    elif r < 0.5:
        spec = response_spec(rng, False, 0.4)[0]
    elif r < 0.65:
        spec = response_spec(rng, True, 0.4)[0]
    elif r < 0.8:
        spec = eom_spec(rng) if rng.random() < 0.5 else ["EndOfMessage", typed_headers(rng, header_list(rng, 0.3))]
    elif r < 0.92:
        spec = data_spec(rng, rand_bytes(rng, rng.randint(0, 6)))
    else:
        spec = ["ConnectionClosed"]
    other = spec if rng.random() < 0.3 else random_spec(rng)
    return ["event", spec, other, rng.random() < 0.15, rng.choice([400, 418, 431, 501, 0])]


def gen_headers(rng):
    pairs = header_list(rng, 0.25)
    if rng.random() < 0.5:
        pairs += [[pick(rng, [b"Content-Length", b"Transfer-Encoding", b"Connection", b"Expect"]), pick(rng, VALUES)]
                  for _ in range(rng.randint(1, 3))]
    if rng.random() < 0.3:
        pairs.append([b"Content-Length", long_digits(rng)])
    lookups = [pick(rng, [b"connection", b"content-length", b"transfer-encoding", b"expect", b"x-foo", b"Connection", b"host"])
               for _ in range(rng.randint(1, 3))]
    new_values = [pick(rng, VALUES, 0.1) for _ in range(rng.randint(0, 3))]
    set_name = pick(rng, [b"connection", b"content-length", b"transfer-encoding", b"x-foo", b"host", b"expect"])
    version = rng.choice([b"1.1", b"1.0", b"1.1", b"0.9", b"2.0"])
    return ["headers", typed_headers(rng, pairs), lookups, set_name, new_values, version]


def gen_framing(rng):
    if rng.random() < 0.5:
        spec = request_spec(rng, 0.9)[0]
    else:
        spec = response_spec(rng, False, 0.9)[0]
    method = rng.choice([b"GET", b"HEAD", b"CONNECT", b"POST"])
    return ["framing", method, spec]


def gen_server_raw(rng):
    if rng.random() < 0.04:
        data, cuts = huge_head(rng, True), big_splits(rng)
    else:
        data = b"".join(raw_request(rng) for _ in range(rng.randint(1, 3)))
        if rng.random() < 0.08:
            data = bytes([rng.choice(ODD_BYTES)]) + data[rng.randint(0, 3):]
        if rng.random() < 0.3:
            data = mutate(rng, data)
        if rng.random() < 0.1:
            data = data[:rng.randint(0, len(data))]
        cuts = splits(rng, len(data))
    plans = []
    for _ in range(rng.randint(0, 3)):
        plan = []
        if rng.random() < 0.15:
            plan.append(response_spec(rng, True)[0])
        resp, body = response_spec(rng, False)
        plan.append(resp)
        plan += [data_spec(rng, b) for b in body]
        plan.append(eom_spec(rng))
        plans.append(plan)
    size = None if rng.random() < 0.8 else rng.choice([0, 1, 10, 40, 100, 1000])
    return ["server_raw", data, cuts, rng.random() < 0.4, plans, size, rng.randrange(1 << 30)]


def gen_client_raw(rng):
    req, body = request_spec(rng, 0.9)
    plan = [req] + [data_spec(rng, b) for b in body] + [eom_spec(rng) if rng.random() < 0.3 else ["EndOfMessage", None]]
    method = _v(req[1])
    method = method.encode("latin-1") if isinstance(method, str) else bytes(method)
    second = None
    if rng.random() < 0.4:
        req2, body2 = request_spec(rng, 0.9)
        second = [req2] + [data_spec(rng, b) for b in body2] + [eom_spec(rng)]
        if rng.random() < 0.5:
            second = []  # cycle, then read a response that no request asked for
    if rng.random() < 0.04:
        data, cuts = huge_head(rng, False), big_splits(rng)
    else:
        if second == [] and rng.random() < 0.7:
            # a clean first answer, so the cycle happens and the next answer is read with no request
            n = rng.randint(0, 9)
            data = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(n).encode() + b"\r\n\r\n"
            data += b"" if method == b"HEAD" else rand_bytes(rng, n)
        else:
            data = raw_response(rng, bodiless=method == b"HEAD")
        if second is not None or rng.random() < 0.5:
            data += raw_response(rng)
        if rng.random() < 0.3:
            data = mutate(rng, data)
        if rng.random() < 0.1:
            data = data[:rng.randint(0, len(data))]
        cuts = splits(rng, len(data))
    size = None if rng.random() < 0.85 else rng.choice([0, 5, 40, 100])
    return ["client_raw", plan, data, cuts, rng.random() < 0.4, second, size, rng.randrange(1 << 30)]


def gen_pair(rng):
    ops = []
    for _ in range(rng.randint(1, 3)):
        req, body = request_spec(rng, 0.85)
        ops.append(["c", "send", req])
        if rng.random() < 0.4:
            ops.append(["deliver_s", splits(rng, 300)])
        if rng.random() < 0.2:
            ops.append(["s", "send", response_spec(rng, True)[0]])
            ops.append(["deliver_c", splits(rng, 300)])
        for piece in body:
            ops.append(["c", rng.choice(["send", "send", "send_pt"]), data_spec(rng, piece)])
        ops.append(["c", "send", eom_spec(rng)])
        ops.append(["deliver_s", splits(rng, 300)])
        resp, rbody = response_spec(rng, False, 0.85)
        ops.append(["s", "send", resp])
        for piece in rbody:
            ops.append(["s", rng.choice(["send", "send", "send_pt"]), data_spec(rng, piece)])
        ops.append(["s", "send", eom_spec(rng)])
        ops.append(["deliver_c", splits(rng, 300)])
        if rng.random() < 0.85:
            ops.append(["c", "cycle"])
            ops.append(["s", "cycle"])
    # perturb the plausible flow
    for _ in range(rng.randint(0, 3) if rng.random() < 0.6 else 0):
        r = rng.random()
        i = rng.randrange(len(ops) + 1)
        if r < 0.25 and ops:
            del ops[min(i, len(ops) - 1)]
        elif r < 0.45 and len(ops) > 1:
            j = min(i, len(ops) - 2)
            ops[j], ops[j + 1] = ops[j + 1], ops[j]
        elif r < 0.65:
            ops.insert(i, [rng.choice("cs"), "send", random_spec(rng)])
        elif r < 0.75:
            ops.insert(i, [rng.choice("cs"), rng.choice(["close", "fail", "cycle", "eof"])])
        elif r < 0.85:
            ops.insert(i, [rng.choice(["inject_s", "inject_c"]), rng.choice([raw_request, raw_response])(rng)])
        else:
            ops.insert(i, [rng.choice(["deliver_s", "deliver_c"]), splits(rng, 300)])
    ops.append(["deliver_s", [1000]])
    ops.append(["deliver_c", [1000]])
    if rng.random() < 0.3:
        ops.append([rng.choice("cs"), "close"])
        ops.append(["deliver_s", [1000]])
        ops.append(["deliver_c", [1000]])
    return ["pair", ops]


def gen_rbuf(rng):
    ops = []
    for _ in range(rng.randint(1, 12)):
        r = rng.random()
        if r < 0.4:
            ops.append(["add", rng.choice([b"\r\n", b"\n", b"\r", b"a", b"ab\r\n", b"\r\n\r\n", b"\n\n", b"x\r\n\r\ny", b"\n\r\n",
                                           b"GET / HTTP/1.1\r\n", b"\x00", b" ", b"!", b"\""]) * rng.randint(1, 3)])
        elif r < 0.55:
            ops.append(["at_most", rng.randint(0, 6)])
        elif r < 0.7:
            ops.append(["line"])
        elif r < 0.9:
            ops.append(["lines"])
        else:
            ops.append(["invalid"])
    return ["rbuf", ops]


def gen_state(rng):
    names = ["Request", "InformationalResponse", "Response", "Data", "EndOfMessage", "ConnectionClosed"]
    ops = []
    for _ in range(rng.randint(1, 14)):
        r = rng.random()
        if r < 0.65:
            role = rng.choice(["CLIENT", "SERVER"])
            switch = rng.choice([None, None, "_SWITCH_UPGRADE", "_SWITCH_CONNECT"]) if role == "SERVER" else None
            ops.append(["event", role, rng.choice(names), switch])
        elif r < 0.75:
            ops.append(["proposal", rng.choice(["_SWITCH_UPGRADE", "_SWITCH_CONNECT"])])
        elif r < 0.82:
            ops.append(["keep_alive_off"])
        elif r < 0.9:
            ops.append(["error", rng.choice(["CLIENT", "SERVER"])])
        else:
            ops.append(["cycle"])
    return ["state", ops]


def gen(rng):
    r = rng.random()
    if r < 0.10:
        return gen_event(rng)
    if r < 0.17:
        return gen_headers(rng)
    if r < 0.20:
        return gen_framing(rng)
    if r < 0.47:
        return gen_server_raw(rng)
    if r < 0.67:
        return gen_client_raw(rng)
    if r < 0.90:
        return gen_pair(rng)
    if r < 0.95:
        return gen_rbuf(rng)
    return gen_state(rng)


# ------------------------------------------------------------------ execution

def _v(value):
    if isinstance(value, list) and len(value) == 2 and value[0] == "bytearray":
        return bytearray(value[1])
    if isinstance(value, list) and len(value) == 2 and value[0] == "memoryview":
        return memoryview(value[1])
    return value


def _hdrs(pairs):
    return [(_v(n), _v(v)) for n, v in pairs]


def build(spec):
    import h11

    kind = spec[0]
    if kind == "Request":
        kw = dict(method=_v(spec[1]), target=_v(spec[2]), headers=_hdrs(spec[3]))
        if spec[4] is not None:
            kw["http_version"] = _v(spec[4])
        return h11.Request(**kw)
    if kind in ("Response", "InformationalResponse"):
        kw = dict(status_code=spec[1], headers=_hdrs(spec[2]), reason=_v(spec[3]))
        if spec[4] is not None:
            kw["http_version"] = _v(spec[4])
        return getattr(h11, kind)(**kw)
    if kind == "Data":
        return h11.Data(data=_v(spec[1]), chunk_start=spec[2], chunk_end=spec[3])
    if kind == "EndOfMessage":
        return h11.EndOfMessage() if spec[1] is None else h11.EndOfMessage(headers=_hdrs(spec[1]))
    return h11.ConnectionClosed()


def c(value):
    """Plain, type-tagged form of any value h11 hands back."""
    import h11
    from h11._headers import Headers
    from h11._util import Sentinel

    if isinstance(value, Sentinel):
        return ["S", value.__name__]
    if isinstance(value, Headers):
        return ["Headers", [c(x) for x in value], [c(x) for x in value.raw_items()], len(value), bool(value)]
    if isinstance(value, h11.Event):
        name = type(value).__name__
        if isinstance(value, h11.Request):
            return [name, c(value.method), c(value.target), c(value.http_version), c(value.headers)]
        if isinstance(value, (h11.Response, h11.InformationalResponse)):
            return [name, c(value.status_code), c(value.reason), c(value.http_version), c(value.headers)]
        if isinstance(value, h11.Data):
            return [name, c(value.data), c(value.chunk_start), c(value.chunk_end)]
        if isinstance(value, h11.EndOfMessage):
            return [name, c(value.headers)]
        return [name]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return [type(value).__name__, bytes(value).decode("latin-1")]
    if isinstance(value, (list, tuple)):
        return [type(value).__name__, [c(v) for v in value]]
    if isinstance(value, dict):
        return ["dict", sorted([c(k), c(v)] for k, v in value.items())]
    if isinstance(value, (set, frozenset)):
        return [type(value).__name__, sorted(repr(c(v)) for v in value)]
    return [type(value).__name__, repr(value)]


def err(exc):
    return ["!", type(exc).__name__, getattr(exc, "error_status_hint", None)]


def snap(conn):
    """Compact state of one connection after a step, as one string."""
    import hashlib

    import h11
    from h11._util import Sentinel

    def name(v):
        return v.__name__ if isinstance(v, Sentinel) else "?" + repr(c(v))

    states = conn.states
    data, closed = conn.trailing_data
    return "|".join([
        name(conn.our_role), name(conn.their_role), name(conn.our_state), name(conn.their_state),
        name(states.get(h11.CLIENT)), name(states.get(h11.SERVER)), str(len(states)),
        repr(c(conn.their_http_version)), repr(conn.client_is_waiting_for_100_continue),
        repr(conn.they_are_waiting_for_100_continue), type(conn.trailing_data).__name__, type(data).__name__,
        str(len(data)), hashlib.sha256(bytes(data)).hexdigest()[:12], repr(c(closed)),
    ])


def drain(conn, out, limit=40):
    """Call next_event until NEED_DATA, PAUSED, an error or ConnectionClosed."""
    import h11

    last = None
    for _ in range(limit):
        try:
            event = conn.next_event()
        except Exception as exc:
            out.append(err(exc))
            out.append(snap(conn))
            return "error"
        out.append(c(event))
        last = event
        if event is h11.NEED_DATA or event is h11.PAUSED or type(event) is h11.ConnectionClosed:
            break
    out.append(snap(conn))
    return last


def do_send(conn, spec, out, passthrough=False):
    try:
        event = build(spec)
    except Exception as exc:
        out.append(["build"] + err(exc))
        return None
    try:
        if passthrough:
            got = conn.send_with_data_passthrough(event)
            same = None
            if got is not None and type(event).__name__ == "Data":
                same = any(x is event.data for x in got)
            out.append(["sent_pt", c(got), same])
            data = b"".join(got) if got is not None else None
        else:
            data = conn.send(event)
            out.append(["sent", c(data)])
    except Exception as exc:
        out.append(err(exc))
        data = None
    out.append(snap(conn))
    return data


def feed(conn, data, cuts, out, after=None):
    pos, i = 0, 0
    while pos < len(data):
        n = cuts[i % len(cuts)]
        i += 1
        try:
            conn.receive_data(data[pos:pos + n])
        except Exception as exc:
            out.append(err(exc))
        pos += n
        last = drain(conn, out)
        if after is not None:
            after(last)
        if last == "error":
            break  # their state is ERROR now: every later next_event raises the same way


def make_conn(role, size, out):
    import h11

    try:
        if size is None:
            return h11.Connection(getattr(h11, role))
        return h11.Connection(getattr(h11, role), max_incomplete_event_size=size)
    except Exception as exc:
        out.append(err(exc))
        return None


def run_server_raw(case):
    import h11

    _, data, cuts, eof, plans, size, seed = case
    rng = _random.Random(seed)
    out = []
    conn = make_conn("SERVER", size, out)
    plans = list(plans)

    def after(last):
        if not plans:
            return
        ready = conn.our_state is h11.SEND_RESPONSE and conn.their_state is not h11.SEND_BODY
        idle = conn.our_state is h11.IDLE and conn.their_state is h11.IDLE
        if rng.random() < (0.85 if ready else 0.25 if idle else 0.04):
            for spec in plans.pop(0):
                do_send(conn, spec, out)
            try:
                conn.start_next_cycle()
                out.append(["cycled"])
            except Exception as exc:
                out.append(err(exc))
            out.append(snap(conn))
            drain(conn, out)

    feed(conn, data, cuts, out, after)
    after(None)
    if eof:
        conn.receive_data(b"")
        drain(conn, out)
        drain(conn, out)
        if rng.random() < 0.2:
            try:
                conn.receive_data(b"late")
                out.append("accepted")
            except Exception as exc:
                out.append(err(exc))
    out.append(snap(conn))
    return out


def run_client_raw(case):
    import h11

    _, plan, data, cuts, eof, second, size, seed = case
    rng = _random.Random(seed)
    out = []
    conn = make_conn("CLIENT", size, out)
    for spec in plan:
        do_send(conn, spec, out)
    pending = [second] if second is not None else []

    def after(last):
        if pending and conn.our_state is h11.DONE and conn.their_state is h11.DONE and rng.random() < 0.9:
            try:
                conn.start_next_cycle()
                out.append(["cycled"])
            except Exception as exc:
                out.append(err(exc))
            for spec in pending.pop():
                do_send(conn, spec, out)
            drain(conn, out)

    feed(conn, data, cuts, out, after)
    if eof:
        conn.receive_data(b"")
        drain(conn, out)
        drain(conn, out)
    try:
        conn.send_failed()
        out.append(["failed"])
    except Exception as exc:
        out.append(err(exc))
    out.append(snap(conn))
    return out


def run_pair(case):
    import h11

    out = []
    client, server = h11.Connection(h11.CLIENT), h11.Connection(our_role=h11.SERVER)
    conns = {"c": client, "s": server}
    pipes = {"c": bytearray(), "s": bytearray()}  # bytes waiting for delivery to that side
    closed = {"c": False, "s": False}
    for op in case[1]:
        tag = op[0]
        if tag in ("c", "s"):
            conn, peer = conns[tag], "s" if tag == "c" else "c"
            out.append([tag, op[1]])
            if op[1] in ("send", "send_pt"):
                data = do_send(conn, op[2], out, passthrough=op[1] == "send_pt")
                if data:
                    pipes[peer] += data
            elif op[1] == "close":
                do_send(conn, ["ConnectionClosed"], out)
                closed[peer] = True
            elif op[1] == "eof":
                closed[tag] = True
            elif op[1] == "fail":
                conn.send_failed()
                out.append(snap(conn))
            else:
                try:
                    conn.start_next_cycle()
                    out.append(["cycled"])
                except Exception as exc:
                    out.append(err(exc))
                out.append(snap(conn))
        elif tag in ("inject_s", "inject_c"):
            pipes[tag[-1]] += op[1]
        else:
            side = tag[-1]
            conn = conns[side]
            data = bytes(pipes[side])
            pipes[side] = bytearray()
            out.append([tag, len(data)])
            if data:
                feed(conn, data, op[1], out)
            else:
                drain(conn, out)
            if closed[side]:
                conn.receive_data(b"")
                drain(conn, out)
    out.append(snap(client))
    out.append(snap(server))
    return out


def run_event(case):
    import h11

    out = []
    try:
        event = build(case[1])
    except Exception as exc:
        return [["build"] + err(exc)]
    # Events are frozen: setting or deleting an attribute must fail in the same way.
    for attempt in (lambda: setattr(event, "headers", None), lambda: delattr(event, "headers"), lambda: setattr(event, "brand_new", 1)):
        try:
            attempt()
            out.append(["mutable"])
        except Exception as exc:
            out.append(["frozen"] + err(exc))
    out.append(c(event))
    if not isinstance(getattr(event, "data", None), memoryview):  # a memoryview repr shows an address
        out.append(repr(event))
    try:
        other = build(case[2])
        out.append(["eq", event == other, event != other])
    except Exception as exc:
        out.append(err(exc))
    out.append(["isinstance", isinstance(event, h11.Event)])
    for probe in (lambda: hash(event), lambda: setattr(event, "headers", [])):
        try:
            probe()
            out.append("no error")
        except Exception as exc:
            out.append(err(exc))
    headers = getattr(event, "headers", None)
    if headers is not None and type(event) is not h11.EndOfMessage and hasattr(event, "status_code") is False:
        try:  # a Headers object is taken as is, without a new check
            again = h11.Request(method=event.method, target=event.target, headers=headers, http_version=event.http_version)
            out.append(["again", c(again)])
        except Exception as exc:
            out.append(err(exc))
    if case[3]:
        out.append(misc(case[4]))
    if headers is not None:
        out.append([headers == list(headers), headers == [], len(headers), bool(headers)])
        if len(headers):
            out.append([c(headers[0]), c(headers[-1])])
    return out


def misc(hint):
    import h11

    out = [h11.PRODUCT_ID, h11.__version__, list(h11.__all__), repr(h11.CLIENT), type(h11.CLIENT) is h11.CLIENT,
           sorted(n for n in dir(h11) if n.isupper())]
    for make in (lambda: h11.ProtocolError("x"), lambda: h11.LocalProtocolError("x"),
                 lambda: h11.RemoteProtocolError("x", hint), lambda: h11.LocalProtocolError("x", error_status_hint=hint),
                 lambda: h11.Connection(h11.IDLE)):
        try:
            exc = make()
            out.append([type(exc).__name__, getattr(exc, "error_status_hint", None), str(exc),
                        isinstance(exc, h11.ProtocolError), isinstance(exc, Exception)])
        except Exception as exc:
            out.append(err(exc))
    return out


def run_headers(case):
    from h11 import Request
    from h11._headers import get_comma_header, has_expect_100_continue, normalize_and_validate, set_comma_header

    _, pairs, lookups, set_name, new_values, version = case
    out = []
    try:
        headers = normalize_and_validate(_hdrs(pairs))
    except Exception as exc:
        return [err(exc)]
    out.append(c(headers))
    for name in lookups:
        out.append(c(get_comma_header(headers, name)))
    try:
        out.append(c(set_comma_header(headers, set_name, new_values)))
    except Exception as exc:
        out.append(err(exc))
    try:
        hosts = [] if any(n == b"host" for n, _ in headers) else [(b"Host", b"h")]
        req = Request(method=b"GET", target=b"/", headers=headers.raw_items() + hosts, http_version=version)
        out.append(has_expect_100_continue(req))
    except Exception as exc:
        out.append(err(exc))
    return out


def run_framing(case):
    from h11._connection import _body_framing, _keep_alive

    try:
        event = build(case[2])
    except Exception as exc:
        return [["build"] + err(exc)]
    out = []
    for fn in (lambda: _body_framing(case[1], event), lambda: _keep_alive(event)):
        try:
            out.append(c(fn()))
        except Exception as exc:
            out.append(err(exc))
    return out


def run_rbuf(case):
    from h11._receivebuffer import ReceiveBuffer

    buf = ReceiveBuffer()
    out = []
    for op in case[1]:
        if op[0] == "add":
            buf += op[1]
            out.append(None)
        elif op[0] == "at_most":
            out.append(c(buf.maybe_extract_at_most(op[1])))
        elif op[0] == "line":
            out.append(c(buf.maybe_extract_next_line()))
        elif op[0] == "lines":
            out.append(c(buf.maybe_extract_lines()))
        else:
            out.append(buf.is_next_line_obviously_invalid_request_line())
        out.append([c(bytes(buf)), len(buf), bool(buf)])
    return out


def run_state(case):
    import h11
    from h11 import _state

    cs = _state.ConnectionState()
    out = []
    for op in case[1]:
        try:
            if op[0] == "event":
                switch = getattr(_state, op[3]) if op[3] else None
                cs.process_event(getattr(h11, op[1]), getattr(h11, op[2]), switch)
            elif op[0] == "proposal":
                cs.process_client_switch_proposal(getattr(_state, op[1]))
            elif op[0] == "keep_alive_off":
                cs.process_keep_alive_disabled()
            elif op[0] == "error":
                cs.process_error(getattr(h11, op[1]))
            else:
                cs.start_next_cycle()
            out.append("ok")
        except Exception as exc:
            out.append(err(exc))
        out.append([c(cs.states), cs.keep_alive, c(cs.pending_switch_proposals)])
    return out


RUNNERS = {"event": run_event, "headers": run_headers, "framing": run_framing, "server_raw": run_server_raw,
           "client_raw": run_client_raw, "pair": run_pair, "rbuf": run_rbuf, "state": run_state}


def run(case):
    import json

    # One string per case: the forms inside are already type-tagged by c(), and a
    # single string keeps the worker's generic canon and JSON dump cheap.
    return json.dumps(RUNNERS[case[0]](case), separators=(",", ":"))
