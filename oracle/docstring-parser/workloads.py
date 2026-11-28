"""Timing workloads for docstring_parser. Upstream has no benchmark inputs, so inputs come from seeded generators.

Each workload is one library call (or one parse plus one compose) on one
docstring. The size is the number of documented items, chosen so that the
docstring is about 300 characters at S, 5,000 at M and 80,000 at L.
run() returns a canonical form of the result, so the digest covers every
field of the parsed Docstring.
"""
import docstring_parser
from docstring_parser import google, numpydoc, rest

SIZES = {"S": 2, "M": 62, "L": 1000}
WALL_COUNTS = {"S": 10000, "M": 1500, "L": 100}  # calls in the wall-clock check; about half a second for the original
WORDS = ["value", "the", "number", "of", "items", "to", "process", "list", "café", "optional", "flag", "path", "mode", "x", "result", "if", "set"]
TYPES = ["int", "str", "bool", "float", "list of str", "dict", "Optional[int]", "Callable[[int], str]"]


def sentence(rng, lo=3, hi=9):
    return " ".join(rng.choice(WORDS) for _ in range(rng.randint(lo, hi)))


def make_google(rng, size):
    lines = [sentence(rng).capitalize() + ".", "", sentence(rng, 6, 12) + ".", "", "Args:"]
    for i in range(size):
        typ = rng.choice(TYPES) + (", optional" if rng.random() < 0.3 else "")
        lines.append(f"    arg_{i} ({typ}): {sentence(rng)}." + (f" Defaults to {rng.randint(0, 99)}." if rng.random() < 0.3 else ""))
        if rng.random() < 0.3:
            lines.append("        " + sentence(rng) + ".")
    lines += ["", "Returns:", f"    {rng.choice(TYPES)}: {sentence(rng)}.", "", "Raises:"]
    for i in range(max(1, size // 8)):
        lines.append(f"    Error{i}: {sentence(rng)}.")
    return "\n".join(lines)


def make_numpy(rng, size):
    lines = [sentence(rng).capitalize() + ".", "", sentence(rng, 6, 12) + ".", "", "Parameters", "----------"]
    for i in range(size):
        k = rng.random()
        typ = rng.choice(TYPES) + (", optional" if k < 0.2 else f", default={rng.randint(0, 9)}" if k < 0.35 else "")
        lines.append(f"param_{i} : {typ}")
        lines.append("    " + sentence(rng) + ".")
        if rng.random() < 0.3:
            lines.append("    " + sentence(rng) + f". Default is {rng.randint(0, 9)}.")
    lines += ["", "Returns", "-------", f"out : {rng.choice(TYPES)}", "    " + sentence(rng) + ".", "", "Raises", "------"]
    for i in range(max(1, size // 8)):
        lines += [f"Error{i}", "    " + sentence(rng) + "."]
    lines += ["", "Examples", "--------", ">>> f(1)", "2"]
    return "\n".join(lines)


def make_rest(rng, size):
    lines = [sentence(rng).capitalize() + ".", "", sentence(rng, 6, 12) + ".", ""]
    for i in range(size):
        if rng.random() < 0.5:
            lines.append(f":param {rng.choice(TYPES).split()[0]} name_{i}: {sentence(rng)}.")
        else:
            lines.append(f":param name_{i}: {sentence(rng)}." + (f" Defaults to {rng.randint(0, 9)}." if rng.random() < 0.3 else ""))
            lines.append(f":type name_{i}: {rng.choice(TYPES)}")
        if rng.random() < 0.2:
            lines.append("    " + sentence(rng) + ".")
    for i in range(max(1, size // 8)):
        lines.append(f":raises Error{i}: {sentence(rng)}.")
    lines += [f":returns: {sentence(rng)}.", f":rtype: {rng.choice(TYPES)}"]
    return "\n".join(lines)


def _meta(m):
    return [type(m).__name__] + [getattr(m, a, "<missing>") for a in ("args", "description", "arg_name", "type_name", "is_optional", "default", "is_generator", "return_name", "version", "snippet")]


def canon(value):
    if type(value).__name__ == "Docstring":
        return ["Docstring", value.short_description, value.long_description, value.blank_after_short_description,
                value.blank_after_long_description, value.style.name, [_meta(m) for m in value.meta]]
    return None


def run_google(text):
    return google.parse(text)


def run_numpy(text):
    return numpydoc.parse(text)


def run_rest_compose(text):
    return docstring_parser.compose(rest.parse(text), rendering_style=docstring_parser.RenderingStyle.CLEAN)


WORKLOADS = {
    "google_parse": (make_google, run_google),
    "numpydoc_parse": (make_numpy, run_numpy),
    "rest_parse_compose": (make_rest, run_rest_compose),
}
