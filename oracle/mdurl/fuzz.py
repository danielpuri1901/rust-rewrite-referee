"""Differential fuzz for mdurl 0.1.2.

gen(rng) builds one case without touching the library. run(case) executes it
against whatever `mdurl` is installed. Only argument types that the signatures
declare are generated.
"""
import string

HEX = "0123456789abcdefABCDEF"
ASCII = "".join(chr(i) for i in range(128))
WIDE = "".join(map(chr, [0xE9, 0xDF, 0x416, 0x4E2D, 0x5D0, 0x1F469, 0x10348, 0x200B, 0xFFFD, 0xA0, 0x131, 0x17F, 0x80, 0x7FF, 0x800, 0xD7FF, 0xE000, 0xFFFF, 0x10000, 0x10FFFF]))
SURROGATES = "".join(map(chr, [0xD800, 0xDBFF, 0xDC00, 0xDFFF]))  # lone surrogates are legal in a Python str
URL_CHARS = ":/?#@[]%;&=+$,.-_~ <>\"`{}|\\^'\t\r\n"
EXCLUDES = [";/?:@&=+$,#", "", ";/?:@&=+$,-_.!~*'()#", "-_.!~*'()", "%", "abc", "/", " ", chr(0) + chr(0x7F), "%25", chr(0xE9), "#" + chr(0x4E2D), "a" + chr(0x80) + "b"]
PROTOCOLS = ["http:", "https:", "HTTP:", "ftp:", "file:", "gopher:", "javascript:", "JavaScript:", "mailto:", "x-y.z+1:", "a:", "http", "", "", ":"]
HOSTS = ["example.com", "a.b.c", "localhost", "[::1]", "[2001:db8::1]", "xn--abc.de", "中文.com", "a_b-c+d", "ex ample.com", "a..b", ".", "", "1.2.3.4", "h" * 70 + ".com", "a" * 300, "a.b" * 90, "host*bad.com", "éx.b!c.d"]


def utf8_escape(rng, ch):
    out = ""
    for byte in ch.encode("utf-8", "surrogatepass"):
        fmt = "%{:02X}" if rng.random() < 0.7 else "%{:02x}"
        out += fmt.format(byte)
    return out


def text(rng, n, alphabet):
    return "".join(rng.choice(alphabet) for _ in range(n))


def escaped_text(rng):
    parts = []
    for _ in range(rng.randint(0, 12)):
        kind = rng.random()
        if kind < 0.25:
            parts.append(utf8_escape(rng, rng.choice(WIDE + ASCII)))
        elif kind < 0.45:
            parts.append("%" + rng.choice(HEX) + rng.choice(HEX))  # any byte, often invalid UTF-8
        elif kind < 0.55:
            seq = utf8_escape(rng, rng.choice(WIDE))
            parts.append(seq[: rng.randint(1, len(seq))])  # cut inside a sequence
        elif kind < 0.62:
            parts.append(rng.choice(["%", "%%", "%G1", "%1", "%zz", "% 20", "%é"]))
        elif kind < 0.70:
            parts.append(utf8_escape(rng, rng.choice(SURROGATES)))
        elif kind < 0.85:
            parts.append(text(rng, rng.randint(1, 6), string.ascii_letters + string.digits))
        elif kind < 0.93:
            parts.append(text(rng, rng.randint(1, 4), URL_CHARS))
        else:
            parts.append(text(rng, rng.randint(1, 3), WIDE))
    return "".join(parts)


def raw_text(rng):
    parts = []
    for _ in range(rng.randint(0, 12)):
        kind = rng.random()
        if kind < 0.30:
            parts.append(text(rng, rng.randint(1, 5), ASCII))
        elif kind < 0.50:
            parts.append(text(rng, rng.randint(1, 3), WIDE))
        elif kind < 0.65:
            parts.append("%" + text(rng, rng.randint(0, 3), HEX + "gZ%"))
        elif kind < 0.72:
            parts.append(text(rng, rng.randint(1, 2), SURROGATES))
        elif kind < 0.76:
            parts.append(rng.choice(SURROGATES + chr(0xD7FF)) + rng.choice(SURROGATES + chr(0xE000) + chr(0xD7FF) + "a"))  # pairs and near-pairs
        else:
            parts.append(text(rng, rng.randint(1, 6), string.ascii_letters + string.digits + URL_CHARS))
    return "".join(parts)


def exclude(rng):
    kind = rng.random()
    if kind < 0.75:
        return rng.choice(EXCLUDES)
    if kind < 0.97:
        return text(rng, rng.randint(0, 8), ASCII)
    return text(rng, rng.randint(1, 3), ASCII + "é中")  # a non-ASCII exclude character


def url_text(rng):
    if rng.random() < 0.12:
        return raw_text(rng)
    out = rng.choice(PROTOCOLS)
    out += rng.choice(["//", "//", "/", "", "///", "\\\\"])
    if rng.random() < 0.3:
        out += rng.choice(["user", "user:pw", "a@b", "", "u%20s", "é"]) + "@"
    if rng.random() < 0.6:
        out += rng.choice(HOSTS)
    else:
        out += ".".join(text(rng, rng.randint(0, 70), string.ascii_letters + string.digits + "-_+" + (WIDE if rng.random() < 0.1 else "")) for _ in range(rng.randint(1, 5)))
    if rng.random() < 0.4:
        out += ":" + (rng.choice(["80", "8080", "", "0", "99999", "8a", "-1", chr(0x663)]) if rng.random() < 0.5 else text(rng, rng.randint(1, 6), string.digits + ("a:" if rng.random() < 0.1 else "")))

    if rng.random() < 0.7:
        out += "/" + "/".join(text(rng, rng.randint(0, 6), string.ascii_letters + "%.-_ ;'{}") for _ in range(rng.randint(0, 4)))
    if rng.random() < 0.4:
        out += "?" + text(rng, rng.randint(0, 10), string.ascii_letters + "=&?#/ %")
    if rng.random() < 0.3:
        out += "#" + text(rng, rng.randint(0, 8), string.ascii_letters + "#?/ ")
    if rng.random() < 0.15:
        out = rng.choice([" ", "\t", "\n", "  "]) + out + rng.choice([" ", "\r\n", ""])
    if rng.random() < 0.1:
        cut = rng.randint(0, len(out))
        out = out[:cut] + text(rng, rng.randint(1, 3), URL_CHARS + WIDE) + out[cut:]
    return out


def url_fields(rng):
    def opt(choices):
        return rng.choice(choices + [None])
    return [
        opt(["http:", "mailto:", "", "x"]), rng.random() < 0.5, opt(["user", "u:p", ""]), opt(["80", "", "0"]),
        opt(["example.com", "::1", "a:b", "", "[::1]"]), opt(["#h", "", "#"]), opt(["?q=1", "", "?"]), opt(["/p", "", "p q"]),
    ]


CALL_SHAPES = ["decode_kw", "encode_kw", "encode_positional_flag", "decode_extra", "parse_positional_flag", "parse_kw", "format_kw", "unknown_kw"]


def stretch(rng, value):
    """Repeat a short value up to a length between 1 thousand and 30 thousand characters."""
    if not value:
        return value
    target = int(10 ** rng.uniform(3, 4.5))
    return (value * (target // len(value) + 1))[:target]


def gen(rng):
    case = gen_short(rng)
    if rng.random() < 0.015 and case[0] in ("decode", "encode", "parse", "roundtrip", "call"):
        index = 2 if case[0] == "call" else 1
        case[index] = stretch(rng, case[index])
    return case


def gen_short(rng):
    if rng.random() < 0.01:
        return ["constants"]
    if rng.random() < 0.06:
        return ["call", rng.choice(CALL_SHAPES), raw_text(rng) if rng.random() < 0.5 else url_text(rng), exclude(rng)]
    kind = rng.random()
    if kind < 0.30:
        if rng.random() < 0.6:
            return ["decode", escaped_text(rng)]
        return ["decode", escaped_text(rng), exclude(rng)]
    if kind < 0.60:
        mode = rng.random()
        if mode < 0.4:
            return ["encode", raw_text(rng)]
        if mode < 0.7:
            return ["encode", raw_text(rng), exclude(rng)]
        return ["encode", raw_text(rng), exclude(rng), rng.random() < 0.5]
    if kind < 0.85:
        return ["parse", url_text(rng), rng.random() < 0.3]
    if kind < 0.93:
        return ["format", url_fields(rng)]
    if kind < 0.97:
        return ["roundtrip", url_text(rng), rng.random() < 0.3]
    return ["parse_url", url_fields(rng)]


def run(case):
    import mdurl

    name = case[0]
    if name == "constants":
        return [mdurl.DECODE_DEFAULT_CHARS, mdurl.DECODE_COMPONENT_CHARS, mdurl.ENCODE_DEFAULT_CHARS, mdurl.ENCODE_COMPONENT_CHARS,
                mdurl.__version__, mdurl.__all__, mdurl.URL._fields, mdurl.URL.__name__, sorted(n for n in dir(mdurl) if not n.startswith("__"))]
    if name == "call":  # how the arguments are passed is part of the surface
        shape, value, excl = case[1:]
        if shape == "decode_kw":
            return mdurl.decode(string=value, exclude=excl)
        if shape == "encode_kw":
            return mdurl.encode(string=value, exclude=excl, keep_escaped=False)
        if shape == "encode_positional_flag":
            return mdurl.encode(value, excl, True)
        if shape == "decode_extra":
            return mdurl.decode(value, excl, excl)
        if shape == "parse_positional_flag":
            return mdurl.parse(value, True)
        if shape == "parse_kw":
            return mdurl.parse(url=value, slashes_denote_host=True)
        if shape == "format_kw":
            return mdurl.format(url=mdurl.parse(value))
        return mdurl.decode(value, unknown=excl)
    if name == "decode":
        return mdurl.decode(*case[1:])
    if name == "encode":
        if len(case) == 4:
            return mdurl.encode(case[1], case[2], keep_escaped=case[3])
        return mdurl.encode(*case[1:])
    if name == "parse":
        return mdurl.parse(case[1], slashes_denote_host=case[2])
    if name == "format":
        return mdurl.format(mdurl.URL(*case[1]))
    if name == "roundtrip":
        parsed = mdurl.parse(case[1], slashes_denote_host=case[2])
        return [parsed, mdurl.format(parsed), isinstance(parsed, mdurl.URL), isinstance(parsed, tuple), parsed._fields, parsed._asdict()]
    url = mdurl.URL(*case[1])
    same = mdurl.parse(url)
    return [same, same is url, url == tuple(case[1]), url._replace(port="1")]
