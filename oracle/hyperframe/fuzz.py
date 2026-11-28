"""Differential fuzz for hyperframe 6.1.0.

gen(rng) builds one JSON-friendly case without touching the library. run(case)
executes it against whatever `hyperframe` is installed and returns one compact
JSON string: every step as ["ok", value] or ["exc", class name]. Exception
messages are not recorded inside a case, so a different message is never a
hard divergence. The one exception is UnknownFrameError, whose __str__,
frame_type and length are public behavior.

Case kinds:
  build     construct a frame (valid and invalid arguments), apply mutations,
            record every field, flags, body_len, serialize() and repr(), then
            parse the serialized bytes back with parse_frame_header and
            parse_body and record the parsed frame.
  parse     parse generated wire bytes: well-formed and malformed headers and
            bodies for every frame type, unknown types, reserved bits, every
            flag byte; record the frame after the header, after the body (also
            after a failed body parse, since parse_body sets fields before it
            raises), then serialize() and repr().
  into      parse_flags and parse_body on a frame that was built with fields,
            so state kept from the constructor is part of the result.
  explain   Frame.explain on a memoryview, with the printed text.
  flags     a Flags object and a sequence of set operations.
  flag      a Flag named tuple.
  constants module constants, class attributes, FRAMES, the class hierarchy.
  copy      pickle round trips (several protocols), copy.copy and copy.deepcopy
            of a built or parsed frame, or of its flags; record the copy.
  mro       the names in __mro__ of every frame class, Frame, Padding,
            Priority, Flag, Flags and the exception classes, also via
            type(instance) where an instance is cheap to build.
  bufparse  parse_frame_header and parse_body on buffers that are not plain
            byte memoryviews: casts to other formats, views over array.array,
            non-contiguous and reversed views, empty strided views, bytearray.
  emptyall  parse_body of every frame type on several empty strided views.

Byte strings are written as ["b", hex] or ["rep", hex, length] (the hex
repeated up to the length); ["mv", spec] is a memoryview of a byte string.
Flags never leak set iteration order: iteration is sorted, and frame flags
are only assigned as lists or sets of at most one element.
"""
import array
import contextlib
import copy
import hashlib
import io
import json
import pickle
import warnings
from collections.abc import Set

CLASSES = ["DataFrame", "HeadersFrame", "PriorityFrame", "RstStreamFrame", "SettingsFrame", "PushPromiseFrame", "PingFrame",
           "GoAwayFrame", "WindowUpdateFrame", "ContinuationFrame", "AltSvcFrame", "ExtensionFrame", "Frame"]
CLASS_WEIGHTS = [12, 14, 7, 6, 9, 9, 7, 7, 8, 6, 7, 6, 2]
TYPE_OF = {"DataFrame": 0, "HeadersFrame": 1, "PriorityFrame": 2, "RstStreamFrame": 3, "SettingsFrame": 4, "PushPromiseFrame": 5,
           "PingFrame": 6, "GoAwayFrame": 7, "WindowUpdateFrame": 8, "ContinuationFrame": 9, "AltSvcFrame": 10}
DEFINED = {  # flag names and bits per class, written out so gen never imports the library
    "DataFrame": [("END_STREAM", 0x01), ("PADDED", 0x08)],
    "HeadersFrame": [("END_STREAM", 0x01), ("END_HEADERS", 0x04), ("PADDED", 0x08), ("PRIORITY", 0x20)],
    "SettingsFrame": [("ACK", 0x01)],
    "PushPromiseFrame": [("END_HEADERS", 0x04), ("PADDED", 0x08)],
    "PingFrame": [("ACK", 0x01)],
    "ContinuationFrame": [("END_HEADERS", 0x04)],
}
BY_TYPE = {t: c for c, t in TYPE_OF.items()}
HAS_STREAM = {"DataFrame", "HeadersFrame", "PriorityFrame", "RstStreamFrame", "PushPromiseFrame", "ContinuationFrame"}
NO_STREAM = {"SettingsFrame", "PingFrame", "GoAwayFrame"}
DEFAULT_SID = {"SettingsFrame", "PingFrame", "GoAwayFrame"}
PADDING = {"DataFrame", "HeadersFrame", "PushPromiseFrame"}
ALL_FLAG_NAMES = ["END_STREAM", "END_HEADERS", "PADDED", "PRIORITY", "ACK"]
BAD_FLAG_NAMES = ["BOGUS", "end_stream", "", "ACK ", chr(0xE9)]
FIELDS = {
    "DataFrame": ["data", "pad_length", "flow_controlled_length"],
    "HeadersFrame": ["data", "pad_length", "depends_on", "stream_weight", "exclusive"],
    "PriorityFrame": ["depends_on", "stream_weight", "exclusive"],
    "RstStreamFrame": ["error_code"],
    "SettingsFrame": ["settings"],
    "PushPromiseFrame": ["promised_stream_id", "data", "pad_length"],
    "PingFrame": ["opaque_data"],
    "GoAwayFrame": ["last_stream_id", "error_code", "additional_data"],
    "WindowUpdateFrame": ["window_increment"],
    "ContinuationFrame": ["data"],
    "AltSvcFrame": ["origin", "field"],
    "ExtensionFrame": ["flag_byte", "body"],
    "Frame": [],
}
SETTABLE = {name: [f for f in fields if f != "flow_controlled_length"] for name, fields in FIELDS.items()}
COMMON = ["type", "stream_id", "body_len", "stream_association"]
SETTINGS_NAMES = ["HEADER_TABLE_SIZE", "ENABLE_PUSH", "MAX_CONCURRENT_STREAMS", "INITIAL_WINDOW_SIZE", "MAX_FRAME_SIZE",
                  "MAX_HEADER_LIST_SIZE", "ENABLE_CONNECT_PROTOCOL"]
EXCEPTIONS = ["HyperframeError", "UnknownFrameError", "InvalidPaddingError", "InvalidFrameError", "InvalidDataError"]
FRAME_PUBLIC = CLASSES + ["Padding", "Priority", "Flag", "Flags", "FRAMES", "FRAME_MAX_LEN", "FRAME_MAX_ALLOWED_LEN",
                          "InvalidDataError", "InvalidFrameError", "InvalidPaddingError", "UnknownFrameError"]
FLAGS_NAMES = ["END_STREAM", "ACK", "PADDED", "PRIORITY", "END_HEADERS", "X", "", "a b", chr(0xE9)]


# ---------------------------------------------------------------- generators

def bspec(rng, short=False):
    if not short and rng.random() < 0.03:
        n = rng.choice([255, 256, 257, 300, 511, 1000, 4100, 70000] if rng.random() < 0.1 else [255, 256, 257, 300, 511, 1000])
        return ["rep", rng.randbytes(rng.randint(1, 6)).hex(), n]
    n = rng.choice([0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, rng.randint(0, 30)])
    return ["b", rng.randbytes(n).hex()]


def data_spec(rng):
    spec = bspec(rng)
    return ["mv", spec] if rng.random() < 0.12 else spec


def u32(rng):
    r = rng.random()
    if r < 0.4:
        return rng.randint(0, 20)
    if r < 0.6:
        return rng.randint(0, 2 ** 32 - 1)
    if r < 0.97:
        return rng.choice([0, 1, 2, 3, 0x7FFFFFFE, 0x7FFFFFFF, 0x80000000, 0x80000001, 2 ** 32 - 2, 2 ** 32 - 1])
    return rng.choice([2 ** 32, -1, 2 ** 40])


def sid(rng, cname):
    pool = [1, 1, 2, 3, 4, 5, 7, 100, 0x7FFFFFFF, 0x80000000, 0x80000001, 2 ** 32 - 1, rng.randint(1, 2 ** 31 - 1)]
    if cname in NO_STREAM:
        zero = 0.75
    elif cname in HAS_STREAM:
        zero = 0.15
    else:
        zero = 0.45
    if rng.random() < zero:
        return 0
    if rng.random() < 0.02:
        return rng.choice([-1, 2 ** 33 + 5])
    return rng.choice(pool)


def pad(rng):
    return rng.choice([0, 0, 0, 1, 2, 3, 5, 10, 255, rng.randint(0, 20)] + ([256, -1] if rng.random() < 0.1 else []))


def weight(rng):
    return rng.choice([0, 1, 15, 16, 128, 255, rng.randint(0, 255)] + ([256, -1] if rng.random() < 0.1 else []))


def window(rng):
    return rng.choice([0, 1, 2, 3, 100, 65535, 2 ** 31 - 2, 2 ** 31 - 1, 2 ** 31, 2 ** 31 + 1, 2 ** 32 - 1, rng.randint(0, 2 ** 32 - 1)]
                      + ([2 ** 32, -1] if rng.random() < 0.1 else []))


def promised(rng):
    return rng.choice([0, 1, 2, 3, 4, 6, 7, 100, 101, 0x7FFFFFFE, 0x7FFFFFFF, 0x80000000, 0x80000002, rng.randint(0, 2 ** 32 - 1)])


def settings(rng):
    r = rng.random()
    if r < 0.1:
        return None
    if r < 0.2:
        return ["d", []]
    pairs = []
    for _ in range(rng.randint(1, 5)):
        key = rng.choice([1, 2, 3, 4, 5, 6, 8, 0, 7, 9, 255, 256, 257, 0x1FF, 0xFFFF, rng.randint(0, 0xFFFF)] + ([-1, 0x10000] if rng.random() < 0.05 else []))
        pairs.append([key, u32(rng)])
    return ["d", pairs]


def altsvc_bytes(rng):
    if rng.random() < 0.07:
        return rng.choice([["s", "h2"], ["s", ""], None, ["mv", ["b", "6869"]]])
    return bspec(rng)


FIELD_MAKERS = {
    "data": data_spec,
    "pad_length": pad,
    "depends_on": u32,
    "stream_weight": weight,
    "exclusive": lambda rng: rng.random() < 0.5,
    "error_code": u32,
    "settings": settings,
    "promised_stream_id": promised,
    "opaque_data": lambda rng: ["b", rng.randbytes(rng.choice([0, 1, 4, 7, 8, 8, 8, 9, 12])).hex()],
    "last_stream_id": u32,
    "additional_data": bspec,
    "window_increment": window,
    "origin": altsvc_bytes,
    "field": altsvc_bytes,
    "flag_byte": lambda rng: rng.randint(0, 255) if rng.random() < 0.97 else 256,
    "body": bspec,
}


def flag_names(rng, cname):
    defined = [n for n, _ in DEFINED.get(cname, [])]
    names = []
    for _ in range(rng.choice([0, 1, 1, 2, 2, 3, 4])):
        r = rng.random()
        if defined and r < 0.85:
            names.append(rng.choice(defined))
        elif r < 0.95:
            names.append(rng.choice(ALL_FLAG_NAMES))
        else:
            names.append(rng.choice(BAD_FLAG_NAMES))
    return names


def gen_ctor(rng, cname=None):
    cname = cname or rng.choices(CLASSES, CLASS_WEIGHTS)[0]
    pos, kw = [], []
    s = sid(rng, cname)
    if cname == "ExtensionFrame":
        t = rng.choice([rng.randint(0, 255), rng.randint(11, 255), 0x0B, 0xFF, 0x10, 0, 1]) if rng.random() < 0.97 else rng.choice([256, -1])
        if rng.random() < 0.6:
            pos += [t, s]
        else:
            kw += [["type", t], ["stream_id", s]]
    elif cname in DEFAULT_SID and rng.random() < 0.3:
        pass
    elif rng.random() < 0.75:
        pos.append(s)
    else:
        kw.append(["stream_id", s])
    for field in SETTABLE[cname]:
        if field in ("depends_on", "stream_weight", "exclusive", "pad_length") or rng.random() < 0.75:
            if rng.random() < 0.7:
                kw.append([field, FIELD_MAKERS[field](rng)])
    if rng.random() < 0.75:
        names = flag_names(rng, cname)
        kw.append(["flags", ["t" if rng.random() < 0.5 else "l", names]])
    return ["ctor", cname, pos, kw]


def gen_ops(rng, cname, n):
    ops = []
    for _ in range(n):
        r = rng.random()
        settable = SETTABLE[cname] + ["stream_id"]
        if r < 0.3:
            field = rng.choice(settable)
            maker = FIELD_MAKERS.get(field)
            value = maker(rng) if maker else sid(rng, cname)
            ops.append(["set", field, value])
        elif r < 0.45:
            names = flag_names(rng, cname)
            if rng.random() < 0.3:
                ops.append(["flags_assign", ["set", names[:1]]])
            else:
                ops.append(["flags_assign", ["l", names]])
        elif r < 0.65:
            ops.append(["flag_add", rng.choice(flag_names(rng, cname) or ALL_FLAG_NAMES)])
        elif r < 0.75:
            ops.append(["flag_discard", rng.choice(ALL_FLAG_NAMES + BAD_FLAG_NAMES[:1])])
        elif r < 0.92:
            ops.append(["parse_flags", rng.randint(0, 255) if rng.random() < 0.6 else rng.choice([0, 0xFF, 0x01, 0x04, 0x08, 0x20, 0x09, 0x2D])])
        elif cname in PADDING:
            ops.append(["total_padding"])
        else:
            ops.append(["serialize_body"])
    return ops


def flag_byte_for(rng, cname):
    if rng.random() < 0.45:
        return rng.randint(0, 255)
    byte = 0
    for _, bit in DEFINED.get(cname, []):
        if rng.random() < 0.5:
            byte |= bit
    if rng.random() < 0.15:
        byte |= rng.choice([0x02, 0x10, 0x40, 0x80])
    return byte


def body_for(rng, t, flags):
    """A body for type t: mostly laid out the way the type expects, often off by a little."""
    if rng.random() < 0.2:
        return rng.randbytes(rng.choice([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, rng.randint(0, 20)]))
    cname = BY_TYPE.get(t)

    def payload():
        spec = bspec(rng)
        return build_bytes(spec)

    def padded(core):
        if not flags & 0x08:
            return core
        n = rng.choice([0, 0, 1, 2, 3, rng.randint(0, 12)])
        out = core + bytes(n)
        target = rng.random()
        if target < 0.55:
            value = n
        elif target < 0.85:
            value = len(out) + 1 + rng.choice([-3, -2, -1, 0, 1, 2])  # pad length near the whole body length
        else:
            value = rng.randint(0, 255)
        return bytes([max(0, min(value, 255))]) + out

    def priority():
        dep = rng.choice([0, 1, 3, 0x7FFFFFFF, rng.randint(0, 2 ** 31 - 1)]) | (0x80000000 if rng.random() < 0.4 else 0)
        return dep.to_bytes(4, "big") + bytes([weight(rng) & 0xFF])

    if cname == "DataFrame":
        return padded(payload())
    if cname == "HeadersFrame":
        core = (priority() if flags & 0x20 else b"") + payload()
        return padded(core)
    if cname == "PriorityFrame":
        body = priority()
        return body[:rng.choice([5, 5, 5, 0, 1, 4])] + (bytes(rng.choice([1, 2])) if rng.random() < 0.2 else b"")
    if cname == "RstStreamFrame":
        return (u32(rng) & 0xFFFFFFFF).to_bytes(4, "big") if rng.random() < 0.8 else rng.randbytes(rng.choice([0, 3, 5, 8]))
    if cname == "SettingsFrame":
        out = b""
        for _ in range(rng.choice([0, 0, 1, 2, 3, 5])):
            out += rng.choice([1, 2, 3, 4, 5, 6, 8, 0, 9, 0xFFFF, rng.randint(0, 0xFFFF)]).to_bytes(2, "big") + rng.randint(0, 2 ** 32 - 1).to_bytes(4, "big")
        if rng.random() < 0.2:
            out += rng.randbytes(rng.randint(1, 5))
        return out
    if cname == "PushPromiseFrame":
        pid = promised(rng) & 0xFFFFFFFF
        core = pid.to_bytes(4, "big")[:rng.choice([4, 4, 4, 4, 2, 0])] + payload()
        return padded(core)
    if cname == "PingFrame":
        return rng.randbytes(rng.choice([8, 8, 8, 0, 7, 9, 16]))
    if cname == "GoAwayFrame":
        out = rng.randbytes(8) if rng.random() < 0.85 else rng.randbytes(rng.randint(0, 7))
        if rng.random() < 0.6:
            out += payload()
        return out
    if cname == "WindowUpdateFrame":
        if rng.random() < 0.85:
            return (window(rng) & 0xFFFFFFFF).to_bytes(4, "big")
        return rng.randbytes(rng.choice([0, 2, 3, 5, 8]))
    if cname == "ContinuationFrame":
        return payload()
    if cname == "AltSvcFrame":
        origin = build_bytes(bspec(rng, short=True))
        n = len(origin) + rng.choice([0, 0, 0, 0, 1, 2, -1, 100])
        out = max(n, 0).to_bytes(2, "big") + origin + payload()
        return out[:rng.choice([len(out)] * 6 + [0, 1, 2])]
    return payload()


def gen_wire(rng):
    r = rng.random()
    if r < 0.72:
        t = rng.randint(0, 10)
    elif r < 0.88:
        t = rng.randint(0, 255)
    else:
        t = rng.choice([0x0B, 0x0C, 0x10, 0xFF, 0xFE])
    cname = BY_TYPE.get(t, "ExtensionFrame")
    flags = flag_byte_for(rng, cname)
    body = body_for(rng, t, flags)
    s = sid(rng, cname) & 0x7FFFFFFF if rng.random() < 0.97 else rng.randint(0, 2 ** 31 - 1)
    if rng.random() < 0.2:
        s |= 0x80000000
    r = rng.random()
    if r < 0.82:
        length = len(body)
    elif r < 0.92:
        length = max(0, len(body) + rng.choice([-2, -1, 1, 2, 6]))
    else:
        length = rng.choice([0x100, 0x1FF, 0xFFFF, 0x10000, 0x4000, 0x4001, 2 ** 24 - 1, rng.randint(0, 2 ** 24 - 1)])
    header = length.to_bytes(3, "big") + bytes([t, flags]) + s.to_bytes(4, "big")
    return header + body


def gen_flags(rng):
    if rng.random() < 0.25:
        defined = ["cls", rng.choice(CLASSES)]
    else:
        defined = [[rng.choice(FLAGS_NAMES), rng.choice([0, 1, 2, 4, 8, 0x20, 0x80])] for _ in range(rng.randint(0, 4))]
    ops = []
    for _ in range(rng.randint(1, 10)):
        r = rng.random()
        name = rng.choice(FLAGS_NAMES)
        names = [rng.choice(FLAGS_NAMES) for _ in range(rng.randint(0, 3))]
        if r < 0.3:
            ops.append(["add", name])
        elif r < 0.4:
            ops.append(["discard", name])
        elif r < 0.45:
            ops.append(["remove", name])
        elif r < 0.55:
            ops.append(["contains", name])
        elif r < 0.6:
            ops.append([rng.choice(["len", "iter", "repr", "bool", "pop", "hash", "clear"])])
        elif r < 0.75:
            ops.append([rng.choice(["eq", "ne", "le", "lt", "ge", "gt", "isdisjoint"]), names])
        elif r < 0.88:
            ops.append([rng.choice(["ior", "isub", "iand", "ixor"]), names])
        else:
            ops.append([rng.choice(["or", "and", "sub", "xor"]), names[:rng.choice([0, 0, 1, 2])]])
    return ["flags", defined, ops]


VIEW_KINDS = [["plain"], ["cast", "b"], ["cast", "H"], ["cast", "I"], ["cast", "c"], ["arr", "B"], ["arr", "b"], ["arr", "H"],
              ["arr", "I"], ["arr", "Q"], ["arr", "d"], ["step", 2], ["step", 3], ["step", -1], ["empty", 0], ["empty", 1],
              ["ba"], ["mvba"]]
VIEW_WEIGHTS = [2, 4, 5, 6, 2, 2, 3, 3, 4, 2, 1, 7, 3, 4, 3, 2, 3, 2]
COPY_KINDS = ["pickle", "deepcopy", "copy", "fpickle", "fdeepcopy", "fcopy"]


def gen_view(rng):
    v = list(rng.choices(VIEW_KINDS, VIEW_WEIGHTS)[0])
    if v[0] in ("cast", "arr"):
        v.append(rng.random() < 0.5)  # fill: pad the bytes so the item count equals the original byte count
    return v


def gen_extra(rng, r):
    """New case kinds; r is uniform in [0, 1)."""
    if r < 0.08:
        return ["mro"]
    if r < 0.42:
        if rng.random() < 0.6:
            src = ["ctor", gen_ctor(rng)]
        else:
            src = ["wire", gen_wire(rng).hex()]
        return ["copy", src, rng.choice(COPY_KINDS), rng.choice([None, 0, 1, 2, 4, 5])]
    if r < 0.55:
        return ["emptyall", rng.choice([0, 0x08, 0x01, 0x20, 0x29, 0xFF])]
    t = rng.randint(0, 10) if rng.random() < 0.9 else rng.choice([0x0B, 0xFF])
    flags = flag_byte_for(rng, BY_TYPE.get(t, "ExtensionFrame"))
    body = body_for(rng, t, flags)
    cname = BY_TYPE.get(t, "ExtensionFrame")
    s_id = 0 if cname in NO_STREAM else (rng.choice([1, 3, 0x7FFFFFFF]) if cname in HAS_STREAM else rng.choice([0, 1]))
    header = len(body).to_bytes(3, "big") + bytes([t, flags]) + s_id.to_bytes(4, "big")
    hview = gen_view(rng) if rng.random() < 0.5 else ["bytes"]
    return ["bufparse", (header + body).hex(), hview, gen_view(rng)]


def gen(rng):
    r = rng.random()
    if r >= 0.87:  # 13% of all cases: copy, mro and buffer kinds
        return gen_extra(rng, (r - 0.87) / 0.13)
    r = r / 0.87
    if r < 0.005:
        return ["constants"]
    if r < 0.02:
        return ["flag", rng.choice(FLAGS_NAMES), rng.choice([0, 1, 8, 0x20, 255])]
    if r < 0.42:
        ctor = gen_ctor(rng)
        return ["build", ctor, gen_ops(rng, ctor[1], rng.choice([0, 0, 1, 1, 2, 3])), rng.random() < 0.9, rng.choice([True, False, None]), rng.random() < 0.3]
    if r < 0.80:
        wire = gen_wire(rng)
        hcut = 9 if rng.random() < 0.93 else rng.choice([0, 1, 5, 8, 10, 11])
        owner = "Frame" if rng.random() < 0.9 else rng.choice(CLASSES)
        return ["parse", wire.hex(), hcut, rng.choice([True, True, False, None, None]), rng.random() < 0.5, owner]
    if r < 0.88:
        ctor = gen_ctor(rng, rng.choices(CLASSES, CLASS_WEIGHTS)[0])
        cname = ctor[1]
        t = TYPE_OF.get(cname, rng.randint(11, 255))
        flags = flag_byte_for(rng, cname)
        return ["into", ctor, flags, body_for(rng, t, flags).hex()]
    if r < 0.92:
        wire = gen_wire(rng)
        return ["explain", wire.hex()]
    return gen_flags(rng)


# ---------------------------------------------------------------- runner helpers

def build_bytes(spec):
    if spec[0] == "b":
        return bytes.fromhex(spec[1])
    chunk = bytes.fromhex(spec[1])
    return (chunk * (spec[2] // len(chunk) + 1))[:spec[2]]


def decode(x):
    if not isinstance(x, list):
        return x
    tag = x[0]
    if tag in ("b", "rep"):
        return build_bytes(x)
    if tag == "mv":
        return memoryview(decode(x[1]))
    if tag == "d":
        return {decode(k): decode(v) for k, v in x[1]}
    if tag == "l":
        return [decode(v) for v in x[1]]
    if tag == "t":
        return tuple(decode(v) for v in x[1])
    if tag == "set":
        return set(x[1])
    if tag == "s":
        return x[1]
    raise ValueError(tag)


def compact(raw):
    if len(raw) <= 96:
        return raw.hex()
    return [len(raw), raw[:40].hex(), hashlib.sha256(raw).hexdigest()[:16]]


def val(x):
    """A type-tagged, JSON-friendly form that never depends on set order or object addresses."""
    name = type(x).__name__
    if x is None or isinstance(x, (bool, int, float)):
        return [name, repr(x)]
    if isinstance(x, str):
        return [name, x]
    if isinstance(x, memoryview):
        return [name, compact(x.tobytes())]
    if isinstance(x, (bytes, bytearray)):
        return [name, compact(bytes(x))]
    if isinstance(x, dict):
        return [name, [[val(k), val(v)] for k, v in x.items()]]
    if isinstance(x, (list, tuple)):
        return [name, [val(v) for v in x]]
    if isinstance(x, Set):
        return [name, sorted(json.dumps(val(v)) for v in x)]
    return [name, "?"]


def attempt(fn):
    try:
        return ["ok", val(fn())]
    except Exception as exc:
        rec = ["exc", type(exc).__name__]
        if type(exc).__name__ == "UnknownFrameError":
            for get in (lambda: exc.frame_type, lambda: exc.length, lambda: str(exc)):
                try:
                    rec.append(val(get()))
                except Exception as inner:
                    rec.append(["exc", type(inner).__name__])
        return rec


def snap(frame):
    name = type(frame).__name__
    rec = [name]
    for attr in COMMON + FIELDS.get(name, []):
        rec.append(attempt(lambda: getattr(frame, attr)))
    rec.append(attempt(lambda: frame.flags))
    return rec


def full(frame):
    """Fields, then serialize() (which sets body_len), then fields again, then repr()."""
    rec = snap(frame)
    rec.append(attempt(frame.serialize))
    rec.append(snap(frame))
    try:
        assigned = frame.flags
    except Exception:
        assigned = None
    if type(assigned) is set and len(assigned) > 1:  # a plain set we assigned: its repr order depends on string hashing
        rec.append(["skip", len(assigned)])
    else:
        rec.append(attempt(lambda: repr(frame)))
    return rec


def construct(F, ctor):
    _, cname, pos, kw = ctor
    cls = getattr(F, cname)
    return cls(*[decode(a) for a in pos], **{k: decode(v) for k, v in kw})


def do_op(frame, op):
    kind = op[0]
    if kind == "set":
        value = decode(op[2])
        return attempt(lambda: setattr(frame, op[1], value))
    if kind == "flags_assign":
        value = decode(op[1])
        return attempt(lambda: setattr(frame, "flags", value))
    if kind == "flag_add":
        return attempt(lambda: frame.flags.add(op[1]))
    if kind == "flag_discard":
        return attempt(lambda: frame.flags.discard(op[1]))
    if kind == "parse_flags":
        return attempt(lambda: frame.parse_flags(op[1]))
    if kind == "serialize_body":
        return attempt(frame.serialize_body)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        got = attempt(lambda: frame.total_padding)
    return [got, [[w.category.__name__, str(w.message), w.filename.rsplit("/", 1)[-1], w.lineno] for w in caught]]


def parse_wire(F, wire, hcut, strict, as_mv, owner="Frame"):
    out = []
    head = wire[:hcut]
    head = memoryview(head) if as_mv else head
    args = (head,) if strict is None else (head, strict)  # None: rely on the default of strict
    got = attempt(lambda: getattr(F, owner).parse_frame_header(*args))
    if got[0] != "ok":
        out.append(got)
        return out
    frame, length = getattr(F, owner).parse_frame_header(*args)
    out.append(["ok", val(length)])
    out.append(snap(frame))
    out.append(attempt(lambda: frame.parse_body(memoryview(wire[9:9 + length]))))
    out.append(full(frame))
    return out


def run_flags(FL, F, case):
    _, defined, ops = case
    if defined and defined[0] == "cls":
        flags = FL.Flags(getattr(F, defined[1]).defined_flags)
    else:
        flags = FL.Flags([FL.Flag(n, b) for n, b in defined])
    out = []
    for op in ops:
        kind = op[0]
        arg = op[1] if len(op) > 1 else None
        if kind == "add":
            out.append(attempt(lambda: flags.add(arg)))
        elif kind == "discard":
            out.append(attempt(lambda: flags.discard(arg)))
        elif kind == "remove":
            out.append(attempt(lambda: flags.remove(arg)))
        elif kind == "contains":
            out.append(attempt(lambda: arg in flags))
        elif kind == "len":
            out.append(attempt(lambda: len(flags)))
        elif kind == "iter":
            out.append(attempt(lambda: sorted(iter(flags))))
        elif kind == "repr":
            out.append(attempt(lambda: repr(flags)))
        elif kind == "bool":
            out.append(attempt(lambda: bool(flags)))
        elif kind == "pop":
            if len(flags) <= 1:  # pop order of a bigger set depends on string hashing
                out.append(attempt(flags.pop))
            else:
                out.append(["skip", len(flags)])
        elif kind == "hash":
            out.append(attempt(lambda: hash(flags)))
        elif kind == "clear":
            out.append(attempt(flags.clear))
        elif kind in ("eq", "ne", "le", "lt", "ge", "gt"):
            other = set(arg)
            fn = {"eq": lambda: flags == other, "ne": lambda: flags != other, "le": lambda: flags <= other,
                  "lt": lambda: flags < other, "ge": lambda: flags >= other, "gt": lambda: flags > other}[kind]
            out.append(attempt(fn))
        elif kind == "isdisjoint":
            out.append(attempt(lambda: flags.isdisjoint(arg)))
        elif kind in ("ior", "isub", "iand", "ixor"):
            def inplace(kind=kind):
                nonlocal flags
                result = {"ior": lambda: flags.__ior__(arg), "isub": lambda: flags.__isub__(arg),
                          "iand": lambda: flags.__iand__(set(arg)), "ixor": lambda: flags.__ixor__(arg)}[kind]()
                same = result is flags
                return [same, result]
            out.append(attempt(inplace))
        else:
            other = set(arg)
            fn = {"or": lambda: flags | other, "and": lambda: flags & other, "sub": lambda: flags - other, "xor": lambda: flags ^ other}[kind]
            out.append(attempt(fn))
        out.append(val(flags))
    return out


def run_constants(hyperframe, F, FL, E):
    out = [hyperframe.__version__, val(F.FRAME_MAX_LEN), val(F.FRAME_MAX_ALLOWED_LEN), [[val(k), v.__name__] for k, v in F.FRAMES.items()]]
    out.append([hasattr(F, n) for n in FRAME_PUBLIC])
    for cname in CLASSES:
        cls = getattr(F, cname)
        out.append([cname, cls.__name__, val(cls.type), val(cls.stream_association),
                    [[type(fl).__name__, fl.name, fl.bit, list(fl), fl == (fl.name, fl.bit)] for fl in cls.defined_flags],
                    [issubclass(cls, getattr(F, base)) for base in ("Frame", "Padding", "Priority")]])
    out.append([val(getattr(F.SettingsFrame, n)) for n in SETTINGS_NAMES])
    for name in EXCEPTIONS:
        cls = getattr(E, name)
        out.append([name, cls.__name__, [issubclass(cls, base) for base in (Exception, ValueError, E.HyperframeError, E.InvalidFrameError)],
                    getattr(F, name, None) is cls])
    out.append([F.Flag is FL.Flag, F.Flags is FL.Flags, list(FL.Flag._fields), issubclass(FL.Flag, tuple)])
    err = E.UnknownFrameError(0xAB, 7)
    out.append([err.frame_type, err.length, str(err), repr(err.args)])
    return out


def make_view(spec, raw):
    """A buffer over raw described by spec. Deterministic, and built only from the standard library."""
    kind = spec[0]
    if kind == "bytes":
        return raw
    if kind == "plain":
        return memoryview(raw)
    if kind == "ba":
        return bytearray(raw)
    if kind == "mvba":
        return memoryview(bytearray(raw))
    if kind in ("cast", "arr"):
        size = array.array(spec[1]).itemsize if kind == "arr" else {"b": 1, "c": 1, "H": 2, "I": 4}[spec[1]]
        want = len(raw) * size if spec[2] else -(-len(raw) // size) * size
        raw = raw + bytes(want - len(raw))
        if kind == "cast":
            return memoryview(raw).cast(spec[1])
        return memoryview(array.array(spec[1], raw))
    if kind == "step":
        step = spec[1]
        if step < 0:
            return memoryview(raw[::-1])[::-1]
        spread = bytearray(len(raw) * step)
        spread[::step] = raw
        return memoryview(bytes(spread))[::step]
    if spec[1] == 0:  # empty strided views
        return memoryview(b"")[::2]
    return memoryview(b"abcdef")[3:3:2]


def run_copy(F, case):
    _, src, kind, proto = case
    out = []
    if src[0] == "ctor":
        got = attempt(lambda: construct(F, src[1]))
        out.append(got)
        if got[0] != "ok":
            return out
        frame = construct(F, src[1])
    else:
        wire = bytes.fromhex(src[1])
        got = attempt(lambda: F.Frame.parse_frame_header(wire[:9]))
        out.append(got)
        if got[0] != "ok":
            return out
        frame, length = F.Frame.parse_frame_header(wire[:9])
        out.append(attempt(lambda: frame.parse_body(memoryview(wire[9:9 + length]))))
    target = frame.flags if kind.startswith("f") else frame

    def dup():
        if kind.endswith("pickle"):
            return pickle.loads(pickle.dumps(target) if proto is None else pickle.dumps(target, proto))
        return copy.deepcopy(target) if kind.endswith("deepcopy") else copy.copy(target)
    got = attempt(dup)
    if got[0] != "ok":
        out.append(got)
        return out
    clone = dup()
    out.append(type(clone).__name__)
    if kind.startswith("f"):
        out.append(val(clone))
        out.append(attempt(lambda: clone.add("END_STREAM")))
        out.append(val(clone))
        out.append(val(target))
    else:
        out.append(full(clone))
        out.append(full(frame))
    return out


def run_mro(F, FL, E):
    out = []
    for name in CLASSES + ["Padding", "Priority"]:
        out.append([name, [c.__name__ for c in getattr(F, name).__mro__]])
    out.append(["Flags", [c.__name__ for c in FL.Flags.__mro__]])
    out.append(["Flag", [c.__name__ for c in FL.Flag.__mro__]])
    for name in EXCEPTIONS:
        out.append([name, [c.__name__ for c in getattr(E, name).__mro__]])
    for name in CLASSES:
        args = (0x0B, 1) if name == "ExtensionFrame" else (1,)
        out.append(attempt(lambda: [c.__name__ for c in type(getattr(F, name)(*args)).__mro__]))
        out.append(attempt(lambda: [c.__name__ for c in type(getattr(F, name)(*args).flags).__mro__]))
    out.append(attempt(lambda: [c.__name__ for c in type(E.UnknownFrameError(1, 2)).__mro__]))
    out.append(attempt(lambda: [c.__name__ for c in type(FL.Flags([])).__mro__]))
    return out


def run_bufparse(F, case):
    _, wire, hview, bview = case
    wire = bytes.fromhex(wire)
    out = []
    got = attempt(lambda: F.Frame.parse_frame_header(make_view(hview, wire[:9])))
    out.append(got)
    if got[0] == "ok":
        frame, length = F.Frame.parse_frame_header(make_view(hview, wire[:9]))
        out.append(val(length))
        out.append(full(frame))
    got = attempt(lambda: F.Frame.parse_frame_header(wire[:9]))
    if got[0] != "ok":
        out.append(got)
        return out
    frame, length = F.Frame.parse_frame_header(wire[:9])
    out.append(attempt(lambda: frame.parse_body(make_view(bview, wire[9:9 + length]))))
    out.append(full(frame))
    return out


def run_emptyall(F, case):
    out = []
    for t in list(range(11)) + [0x0B]:
        sid_ = 0 if t in (4, 6, 7, 8) else 1
        for spec in (["empty", 0], ["empty", 1], ["step", -1], ["step", 2]):
            frame, _ = F.Frame.parse_frame_header(bytes([0, 0, 0, t, case[1]]) + sid_.to_bytes(4, "big"))
            out.append(attempt(lambda: frame.parse_body(make_view(spec, b""))))
            out.append(snap(frame))
    return out


def run(case):
    import hyperframe
    import hyperframe.exceptions as E
    import hyperframe.flags as FL
    import hyperframe.frame as F

    kind = case[0]
    out = []
    if kind == "constants":
        out = run_constants(hyperframe, F, FL, E)
    elif kind == "flag":
        flag = FL.Flag(case[1], case[2])
        out = [repr(flag), flag.name, flag.bit, flag[0], flag[1], len(flag), list(flag), flag == (case[1], case[2]),
               hash(flag) == hash((case[1], case[2])), val(flag._replace(bit=3)), val(flag._asdict())]
    elif kind == "flags":
        out = run_flags(FL, F, case)
    elif kind == "build":
        _, ctor, ops, roundtrip, strict, as_mv = case
        got = attempt(lambda: construct(F, ctor))
        out.append(got)
        if got[0] != "ok":
            return json.dumps(out, separators=(",", ":"))
        frame = construct(F, ctor)
        for op in ops:
            out.append(do_op(frame, op))
        out.append(full(frame))
        if roundtrip:
            try:
                wire = frame.serialize()
            except Exception as exc:
                out.append(["exc", type(exc).__name__])
            else:
                out += parse_wire(F, wire, 9, strict, as_mv)
    elif kind == "parse":
        _, wire, hcut, strict, as_mv, owner = case
        out = parse_wire(F, bytes.fromhex(wire), hcut, strict, as_mv, owner)
    elif kind == "into":
        _, ctor, flag_byte, body = case
        got = attempt(lambda: construct(F, ctor))
        out.append(got)
        if got[0] == "ok":
            frame = construct(F, ctor)
            out.append(attempt(lambda: frame.parse_flags(flag_byte)))
            out.append(attempt(lambda: frame.parse_body(memoryview(bytes.fromhex(body)))))
            out.append(full(frame))
    elif kind == "copy":
        out = run_copy(F, case)
    elif kind == "mro":
        out = run_mro(F, FL, E)
    elif kind == "bufparse":
        out = run_bufparse(F, case)
    elif kind == "emptyall":
        out = run_emptyall(F, case)
    elif kind == "explain":
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            got = attempt(lambda: F.Frame.explain(memoryview(bytes.fromhex(case[1]))))
        out.append(buf.getvalue())
        if got[0] == "ok":
            with contextlib.redirect_stdout(io.StringIO()):
                frame, length = F.Frame.explain(memoryview(bytes.fromhex(case[1])))
            out.append(val(length))
            out.append(full(frame))
        else:
            out.append(got)
    return json.dumps(out, separators=(",", ":"))
