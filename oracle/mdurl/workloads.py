"""Timing workloads for mdurl. Upstream has no benchmark inputs, so inputs come from seeded generators.

Each workload is one library call on one input. The size is the length of
the input in characters, so small sizes show the cost of crossing into Rust.
"""
import mdurl

SIZES = {"S": 32, "M": 1024, "L": 32768}
WALL_COUNTS = {"S": 100000, "M": 4000, "L": 150}  # calls in the wall-clock check; about half a second for the original
WALL_COUNTS.update({"parse_format-M": 40000, "parse_format-L": 2000})  # parse_format costs about 10 times encode per call
WORDS = ["café", "中文", "naïve", chr(0x1F469), "path", "to", "file name", "a&b=c", "100%", "q?x#y", "user@host", "~tilde", "(x)"]


def plain(rng, size):
    out = []
    length = 0
    while length < size:
        word = rng.choice(WORDS) if rng.random() < 0.5 else "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randint(1, 8)))
        out.append(word)
        length += len(word) + 1
    return "/".join(out)[:size]


def make_encode(rng, size):
    return plain(rng, size)


def make_decode(rng, size):
    text = plain(rng, size)
    out = []
    for ch in text:
        if ch.isascii() and ch.isalnum() and rng.random() < 0.9:
            out.append(ch)
        else:
            out.extend("%{:02X}".format(b) for b in ch.encode())
    return "".join(out)[:size]


def make_url(rng, size):
    head = "https://user@www.example-" + str(rng.randint(0, 999)) + ".com:8080/"
    tail = "?q=" + str(rng.randint(0, 9999)) + "#frag"
    body = max(size - len(head) - len(tail), 0)
    return head + plain(rng, body).replace("?", "_").replace("#", "_").replace(" ", "_") + tail


def run_parse_format(url):
    return mdurl.format(mdurl.parse(url))


WORKLOADS = {
    "encode": (make_encode, mdurl.encode),
    "decode": (make_decode, mdurl.decode),
    "parse_format": (make_url, run_parse_format),
}
