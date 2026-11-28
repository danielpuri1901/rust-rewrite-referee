"""Timing workloads for hyperframe. Upstream has no benchmark inputs, so inputs come from seeded generators.

The size is the number of frames. make() builds plain data without the
library: wire bytes for parsing, or tuples of field values for building.
run() never changes its input and returns either the serialized bytes or a
small tuple of counts and sums over everything it parsed, so the digest
covers the results without hashing frame objects.

  parse_stream      parse `size` wire-format frames of mixed types, header then body
  serialize_mixed   build `size` frames of mixed types from field values and serialize them
  roundtrip_data    serialize DATA and HEADERS frames with payloads (total payload grows
                    with `size`), then parse each one back
"""
import hyperframe

try:
    import hyperframe.frame
except ImportError:  # the referee builds inputs with a stub module in place of the library, and a stub has no submodules
    pass

SIZES = {"S": 4, "M": 128, "L": 4096}
WALL_COUNTS = {"S": 45000, "M": 1800, "L": 55}  # calls in the wall-clock check; about half a second for the original


def _bytes(rng, low, high):
    return rng.randbytes(rng.randint(low, high))


def _header(length, typ, flags, stream_id):
    return length.to_bytes(3, "big") + bytes([typ, flags]) + stream_id.to_bytes(4, "big")


def _wire_frame(rng):
    """One well-formed frame as wire bytes. Types follow a rough real-traffic mix."""
    kind = rng.choices(range(12), [30, 20, 3, 4, 6, 3, 4, 2, 12, 6, 3, 2])[0]
    sid = rng.randrange(1, 2 ** 31, 2)
    flags = 0
    if kind == 0:  # DATA
        payload = _bytes(rng, 0, 96)
        flags = rng.choice([0, 1])
        if rng.random() < 0.3:
            pad = rng.randint(0, 16)
            flags |= 0x08
            payload = bytes([pad]) + payload + bytes(pad)
    elif kind == 1:  # HEADERS
        payload = _bytes(rng, 4, 64)
        flags = rng.choice([0x04, 0x05, 0x00])
        if rng.random() < 0.3:
            flags |= 0x20
            payload = (rng.randrange(0, 2 ** 31) | (0x80000000 if rng.random() < 0.3 else 0)).to_bytes(4, "big") + bytes([rng.randint(0, 255)]) + payload
        if rng.random() < 0.2:
            pad = rng.randint(0, 8)
            flags |= 0x08
            payload = bytes([pad]) + payload + bytes(pad)
    elif kind == 2:  # PRIORITY
        payload = rng.randrange(0, 2 ** 32).to_bytes(4, "big") + bytes([rng.randint(0, 255)])
    elif kind == 3:  # RST_STREAM
        payload = rng.randint(0, 13).to_bytes(4, "big")
    elif kind == 4:  # SETTINGS
        sid = 0
        if rng.random() < 0.3:
            flags, payload = 0x01, b""
        else:
            payload = b"".join(rng.randint(1, 8).to_bytes(2, "big") + rng.randrange(0, 2 ** 32).to_bytes(4, "big") for _ in range(rng.randint(1, 6)))
    elif kind == 5:  # PUSH_PROMISE
        flags = rng.choice([0, 0x04])
        payload = rng.randrange(2, 2 ** 31, 2).to_bytes(4, "big") + _bytes(rng, 0, 48)
    elif kind == 6:  # PING
        sid, flags, payload = 0, rng.choice([0, 1]), _bytes(rng, 8, 8)
    elif kind == 7:  # GOAWAY
        sid = 0
        payload = rng.randrange(0, 2 ** 31).to_bytes(4, "big") + rng.randint(0, 13).to_bytes(4, "big") + _bytes(rng, 0, 24)
    elif kind == 8:  # WINDOW_UPDATE
        sid = rng.choice([0, sid])
        payload = rng.randint(1, 2 ** 31 - 1).to_bytes(4, "big")
    elif kind == 9:  # CONTINUATION
        flags = rng.choice([0, 0x04])
        payload = _bytes(rng, 0, 64)
    elif kind == 10:  # ALTSVC
        origin = b"" if sid else b"https://example.org"
        payload = len(origin).to_bytes(2, "big") + origin + b'h2=":443"; ma=' + str(rng.randint(0, 99999)).encode()
    else:  # an extension type
        kind = rng.choice([0x0B, 0x10, 0xF0])
        flags = rng.randint(0, 255)
        payload = _bytes(rng, 0, 32)
    return _header(len(payload), kind, flags, sid) + payload


def make_stream(rng, size):
    return b"".join(_wire_frame(rng) for _ in range(size))


def run_parse(data):
    parse = hyperframe.frame.Frame.parse_frame_header
    view = memoryview(data)
    end = len(data)
    offset = 0
    counts = [0] * 12
    body = sids = flags = datalen = pads = values = 0
    last = b""
    while offset < end:
        frame, length = parse(view[offset:offset + 9])
        frame.parse_body(view[offset + 9:offset + 9 + length])
        offset += 9 + length
        typ = frame.type
        counts[typ if typ < 11 else 11] += 1
        body += frame.body_len
        sids += frame.stream_id
        flags += len(frame.flags)
        if typ in (0, 1, 5, 9):
            datalen += len(frame.data)
            last = frame.data
            if typ != 9:
                pads += frame.pad_length
        elif typ == 4:
            values += sum(frame.settings.values())
        elif typ == 8:
            values += frame.window_increment
        elif typ in (3, 7):
            values += frame.error_code
        elif typ == 6:
            values += frame.opaque_data[0]
        elif typ == 2:
            values += frame.depends_on + frame.stream_weight + frame.exclusive
        elif typ == 10:
            datalen += len(frame.field)
        else:
            values += frame.flag_byte + len(frame.body)
    return (tuple(counts), body, sids, flags, datalen, pads, values, last)


def make_fields(rng, size):
    """Tuples (kind, stream_id, flags, a, b, c) of plain values; the meaning of a, b, c depends on kind."""
    out = []
    for _ in range(size):
        kind = rng.choices(range(10), [25, 20, 3, 4, 8, 3, 5, 3, 15, 14])[0]
        sid = rng.randrange(1, 2 ** 31, 2)
        if kind == 0:
            pad = rng.choice([0, 0, 0, 4])
            out.append((0, sid, ("END_STREAM", "PADDED") if pad else rng.choice([(), ("END_STREAM",)]), _bytes(rng, 0, 96), pad, 0))
        elif kind == 1:
            flags = rng.choice([("END_HEADERS",), ("END_HEADERS", "END_STREAM"), ("END_HEADERS", "PRIORITY")])
            out.append((1, sid, flags, _bytes(rng, 4, 64), rng.randrange(0, 2 ** 31), rng.randint(0, 255)))
        elif kind == 2:
            out.append((2, sid, (), rng.randrange(0, 2 ** 31), rng.randint(0, 255), rng.random() < 0.5))
        elif kind == 3:
            out.append((3, sid, (), rng.randint(0, 13), 0, 0))
        elif kind == 4:
            pairs = tuple((rng.randint(1, 8), rng.randrange(0, 2 ** 32)) for _ in range(rng.randint(0, 6)))
            out.append((4, 0, () if pairs else ("ACK",), pairs, 0, 0))
        elif kind == 5:
            out.append((5, sid, ("END_HEADERS",), rng.randrange(2, 2 ** 31, 2), _bytes(rng, 0, 48), 0))
        elif kind == 6:
            out.append((6, 0, rng.choice([(), ("ACK",)]), _bytes(rng, 0, 8), 0, 0))
        elif kind == 7:
            out.append((7, 0, (), rng.randrange(0, 2 ** 31), rng.randint(0, 13), _bytes(rng, 0, 24)))
        elif kind == 8:
            out.append((8, rng.choice([0, sid]), (), rng.randint(1, 2 ** 31 - 1), 0, 0))
        else:
            out.append((9, sid, rng.choice([(), ("END_HEADERS",)]), _bytes(rng, 0, 64), 0, 0))
    return tuple(out)


def run_serialize(data):
    F = hyperframe.frame
    out = []
    for kind, sid, flags, a, b, c in data:
        if kind == 0:
            frame = F.DataFrame(sid, a, pad_length=b, flags=flags)
        elif kind == 1:
            frame = F.HeadersFrame(sid, a, depends_on=b, stream_weight=c, flags=flags)
        elif kind == 2:
            frame = F.PriorityFrame(sid, depends_on=a, stream_weight=b, exclusive=c)
        elif kind == 3:
            frame = F.RstStreamFrame(sid, error_code=a)
        elif kind == 4:
            frame = F.SettingsFrame(0, settings=dict(a), flags=flags)
        elif kind == 5:
            frame = F.PushPromiseFrame(sid, promised_stream_id=a, data=b, flags=flags)
        elif kind == 6:
            frame = F.PingFrame(0, opaque_data=a, flags=flags)
        elif kind == 7:
            frame = F.GoAwayFrame(0, last_stream_id=a, error_code=b, additional_data=c)
        elif kind == 8:
            frame = F.WindowUpdateFrame(sid, window_increment=a)
        else:
            frame = F.ContinuationFrame(sid, a, flags=flags)
        out.append(frame.serialize())
    return b"".join(out)


def make_payloads(rng, size):
    """Tuples (is_headers, stream_id, payload, pad_length, end_stream); payloads average about 128 bytes."""
    out = []
    for _ in range(size):
        payload = rng.randbytes(1 + int(rng.expovariate(1 / 128)) % 4096)  # never empty: an empty padded HEADERS body is invalid
        out.append((rng.random() < 0.3, rng.randrange(1, 2 ** 31, 2), payload, rng.choice([0, 0, 0, 7, 255]), rng.random() < 0.2))
    return tuple(out)


def run_roundtrip(data):
    F = hyperframe.frame
    parse = F.Frame.parse_frame_header
    total = datalen = pads = ends = 0
    last = b""
    for is_headers, sid, payload, pad, end in data:
        flags = ["END_STREAM"] if end else []
        if pad:
            flags.append("PADDED")
        if is_headers:
            flags.append("END_HEADERS")
            frame = F.HeadersFrame(sid, payload, pad_length=pad, flags=flags)
        else:
            frame = F.DataFrame(sid, payload, pad_length=pad, flags=flags)
        wire = frame.serialize()
        total += len(wire)
        back, length = parse(wire[:9])
        back.parse_body(memoryview(wire)[9:9 + length])
        datalen += len(back.data)
        pads += back.pad_length
        ends += "END_STREAM" in back.flags
        last = back.data
    return (total, datalen, pads, ends, last[:64])


WORKLOADS = {
    "parse_stream": (make_stream, run_parse),
    "serialize_mixed": (make_fields, run_serialize),
    "roundtrip_data": (make_payloads, run_roundtrip),
}
