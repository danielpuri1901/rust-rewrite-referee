"""Differential fuzz for docstring_parser 0.18.0.

gen(rng) builds one JSON-friendly case without touching the library. run(case)
executes it against whatever `docstring_parser` is installed. canon(value)
gives a type-tagged form of the library's own objects: every Docstring field,
every derived property, and every meta entry with its class name, its base
class names and every typed attribute (a missing attribute is recorded too).

Docstrings come from a grammar of each style (ReST, Google, Numpydoc, Epydoc),
are sometimes mixed across styles, and are then mutated: lines deleted,
duplicated, swapped or re-indented, tabs, CRLF, unicode whitespace, broken
section headers. Unusual characters are built with chr().
"""
import enum
import re

STYLES = ["REST", "GOOGLE", "NUMPYDOC", "EPYDOC"]
RENDER = ["COMPACT", "CLEAN", "EXPANDED"]
INDENTS = ["    ", "  ", "\t", "", " ", "--", "        "]


def U(*cps):
    return "".join(map(chr, cps))


UNI = [U(0xE9), U(0x4E2D, 0x6587), U(0x1F600), U(0x3B1, 0x3B2), U(0xA0), U(0x2003), U(0x200B), U(0x65, 0x301), U(0x130), U(0xDF), U(0x2028), U(0x85), U(0xFEFF)]
WORDS = ["foo", "bar", "the", "value", "x", "None", "True", "int", "str", "list[int]", "Dict[str, int]", "a: b", "c:d", "back\\slash",
         "@at", "::", ":param", "x (int)", "(optional)", ", optional", "defaults to 3", "Defaults to None.", "default=5", "default: 'abc'",
         "Default is \"q\"", "default 7", "Defaults to `x`.", "defaults to a-b.c", ">>> x", "...", "-", "--", "`code`", "*emph*", "[1]", "e.g.",
         "http://x.y/z", "Returns", "Args:", "@param", "default", "is", "=", "1.0", "v2", "'s'", "\"d\""] + UNI
NAMES = ["a", "b", "x_1", "arg", "self", "*args", "**kwargs", "_p", "E", "ValueError", "Ab9", U(0xE9), "1bad", "a b", "a-b", "x?", "a[0]", "`q", "k", "x, y", ""]
TYPES = ["int", "str", "bool", "None", "int?", "list of str", "Optional[int]", "int, optional", "str, default 'x'", "float, default=1.0",
         "int (default)", "bool, default: True", "(optional)", "int(optional)", "Union[int, str]", "Callable[[int], str]", "{1, 2}", "str?",
         "int, default 5", "x(default)3", "a : b", "", "T" + U(0xE9)]
EXC = ["ValueError", "E", "KeyError", "RuntimeError", "e", "Ab", ""]
VERSIONS = ["1.0", "v2.3.1", "0.1a", "10", "V1.2b.c", "1.", "x.y", ""]

GOOGLE_TITLES = ["Arguments", "Args", "Parameters", "Params", "Raises", "Exceptions", "Except", "Attributes", "Example", "Examples", "Returns", "Yields"]
GOOGLE_ODD = ["Note", "Notes", "Todo", "args", "ARGS", "See Also", "Warning", "Args :", "Keyword Args"]
NUMPY_TITLES = ["Parameters", "Params", "Arguments", "Args", "Other Parameters", "Other Params", "Other Arguments", "Other Args", "Receives", "Receive",
                "Raises", "Raise", "Warns", "Warn", "Attributes", "Attribute", "Returns", "Return", "Yields", "Yield", "Examples", "Example",
                "Warnings", "Warning", "See Also", "Related", "Notes", "Note", "References", "Reference"]
NUMPY_KV = {"Parameters", "Params", "Arguments", "Args", "Other Parameters", "Other Params", "Other Arguments", "Other Args", "Receives", "Receive", "Attributes", "Attribute"}
NUMPY_RAISES = {"Raises", "Raise", "Warns", "Warn"}
NUMPY_RET = {"Returns", "Return", "Yields", "Yield"}
NUMPY_EX = {"Examples", "Example"}

META_ATTRS = ("args", "description", "arg_name", "type_name", "is_optional", "default", "is_generator", "return_name", "version", "snippet")
META_CLASSES = ["DocstringMeta", "DocstringParam", "DocstringReturns", "DocstringRaises", "DocstringDeprecated", "DocstringExample"]


# ---------------------------------------------------------------- generators

def words(rng, lo=1, hi=6):
    return " ".join(rng.choice(WORDS) for _ in range(rng.randint(lo, hi)))


def desc_lines(rng, ind):
    """A description: first line plus 0-2 continuation lines indented by ind."""
    first = words(rng) if rng.random() < 0.9 else ""
    if rng.random() < 0.25:
        first += rng.choice([" Defaults to 3.", " defaults to None", " Default is 'a'.", " default=7", " Defaults to x.y."])
    out = [first]
    for _ in range(rng.choice([0, 0, 0, 1, 1, 2])):
        out.append((ind if rng.random() < 0.85 else rng.choice(["", " ", ind + ind])) + words(rng))
    if rng.random() < 0.08:
        out.insert(min(2, len(out)), "")
    return out


def rest_meta(rng, ind):
    k = rng.random()
    name, typ = rng.choice(NAMES), rng.choice(TYPES).replace(" ", "")
    d = desc_lines(rng, ind)
    if k < 0.30:
        key = rng.choice(["param", "param", "parameter", "arg", "argument", "attribute", "key", "keyword"])
        head = f":{key} {typ} {name}:" if rng.random() < 0.5 and typ else f":{key} {name}:"
    elif k < 0.38:
        head = f":type {name}:"
    elif k < 0.50:
        key = rng.choice(["returns", "return", "yields", "yield"])
        head = f":{key} {typ}:" if rng.random() < 0.4 and typ else f":{key}:"
    elif k < 0.57:
        head = rng.choice([":rtype:", ":rtype:", f":rtype {name}:"])
    elif k < 0.68:
        key = rng.choice(["raises", "raise", "except", "exception"])
        head = f":{key} {rng.choice(EXC)}:" if rng.random() < 0.7 else f":{key}:"
    elif k < 0.76:
        key = rng.choice(["deprecated", "deprecation"])
        head = f":{key}:"
        if rng.random() < 0.6:
            d[0] = rng.choice(VERSIONS) + " " + d[0]
    elif k < 0.86:
        head = ":" + " ".join(rng.choice(["meta", "note", "see", "todo", "a", "b", "versionadded", "example"]) for _ in range(rng.randint(1, 3))) + ":"
    else:
        head = rng.choice([":param a b c d:", ":returns a b:", ":raises a b:", ":nocolon text", ":", "::", ":param:", ":: x", ":rtype a b:", ":type:"])
    return [head + (" " if d[0] else "") + d[0]] + d[1:]


def google_section(rng, ind):
    r = rng.random()
    title = rng.choice(GOOGLE_TITLES) if r < 0.88 else rng.choice(GOOGLE_ODD)
    colon = rng.choice([":", ":", ":", ":", "", " :", ":  ", ":\t"])
    lines = [title + colon]
    if title in ("Example", "Examples"):
        for _ in range(rng.randint(0, 3)):
            lines.append(ind + rng.choice([">>> f(1)", "2", "text " + words(rng), ">>> x = 'a: b'", "...     pass"]))
        return lines
    n = rng.randint(0, 4)
    for _ in range(n):
        name = rng.choice(NAMES)
        typ = rng.choice(TYPES)
        d = desc_lines(rng, ind + ind)
        k = rng.random()
        if title in ("Returns", "Yields"):
            if k < 0.4:
                head = f"{typ}: "
            elif k < 0.55:
                head = f"{name} ({typ}): "
            else:
                head = ""
        elif title in ("Raises", "Exceptions", "Except"):
            head = f"{rng.choice(EXC)}: " if k < 0.85 else ""
        else:
            if k < 0.45:
                head = f"{name} ({typ}): "
            elif k < 0.85:
                head = f"{name}: "
            elif k < 0.92:
                head = f"{name}:"
            else:
                head = ""
        lines.append(ind + head + d[0])
        lines.extend(d[1:])
        if rng.random() < 0.06:
            lines.append("")
    return lines


def numpy_section(rng, ind):
    r = rng.random()
    if r < 0.08:
        lines = [".. deprecated::" + rng.choice([" ", "", "  "]) + rng.choice(VERSIONS)]
        for _ in range(rng.randint(0, 2)):
            lines.append(ind + words(rng))
        return lines
    title = rng.choice(NUMPY_TITLES)
    dash = "-" * len(title)
    q = rng.random()
    if q < 0.06:
        dash = dash[:-1]
    elif q < 0.10:
        dash += "-"
    elif q < 0.13:
        dash = "=" * len(title)
    lines = [title + rng.choice(["", "", "", " ", "\t"]), dash + rng.choice(["", "", "", " "])]
    if title in NUMPY_EX:
        for _ in range(rng.randint(0, 4)):
            lines.append(rng.choice([">>> f(1)", "2", "text " + words(rng), ">>> import numpy as np", "", "    indented"]))
        return lines
    if title not in NUMPY_KV | NUMPY_RAISES | NUMPY_RET:
        for _ in range(rng.randint(0, 3)):
            lines.append(rng.choice(["", ind]) + words(rng))
        return lines
    for _ in range(rng.randint(0, 4)):
        name, typ = rng.choice(NAMES), rng.choice(TYPES)
        k = rng.random()
        if title in NUMPY_RAISES:
            head = rng.choice(EXC) or "E"
        elif title in NUMPY_RET:
            head = f"{name} : {typ}" if k < 0.5 else typ or "int"
        else:
            if k < 0.6:
                head = f"{name} : {typ}"
            elif k < 0.75:
                head = f"{name}:{typ}"
            else:
                head = name or "p"
        lines.append(head)
        if rng.random() < 0.85:
            lines.extend(ind + x if x else x for x in desc_lines(rng, ""))
    return lines


def epydoc_meta(rng, ind):
    name, typ = rng.choice(NAMES), rng.choice(TYPES)
    d = desc_lines(rng, ind)
    k = rng.random()
    if k < 0.25:
        head = f"@{rng.choice(['param', 'param', 'keyword'])} {name}:"
    elif k < 0.35:
        head = f"@type {name}:"
        d = [typ] + d[1:]
    elif k < 0.45:
        head = f"@{rng.choice(['ivar', 'cvar', 'var'])} {name}:"
    elif k < 0.55:
        head = f"@raise {rng.choice(EXC)}:" if rng.random() < 0.7 else "@raise:"
    elif k < 0.70:
        head = "@" + rng.choice(["return", "return", "rtype", "yield", "ytype"]) + ":"
        if head in ("@rtype:", "@ytype:"):
            d = [typ] + d[1:]
    elif k < 0.85:
        head = "@" + " ".join(rng.choice(["see", "note", "author", "since", "a", "b1", "x_y", "deprecated", "todo"]) for _ in range(rng.randint(1, 3))) + ":"
    else:
        head = rng.choice(["@: x", "@param: x", "@type: T", "@ x", "@param a b: x", "@return x: y", "@1x: y", "@raise a b: z", "@x", "@rtype x:"])
    return [head + (" " if d[0] else "") + d[0]] + d[1:]


def description_part(rng):
    lines = []
    r = rng.random()
    if r < 0.85:
        lines.append(words(rng, 1, 8))
    elif r < 0.92:
        lines.append("")
    if rng.random() < 0.6:
        if rng.random() < 0.75:
            lines.append("")
        for _ in range(rng.randint(1, 3)):
            lines.append(words(rng, 1, 8) if rng.random() < 0.9 else rng.choice(["", "  " + words(rng)]))
        if rng.random() < 0.6:
            lines.append("")
            if rng.random() < 0.3:
                lines.append("")
    return lines


def style_body(rng, style, ind):
    out = []
    if style == "REST":
        for _ in range(rng.randint(0, 5)):
            out += rest_meta(rng, ind)
    elif style == "GOOGLE":
        for _ in range(rng.randint(0, 3)):
            out += google_section(rng, ind)
            if rng.random() < 0.5:
                out.append("")
            if rng.random() < 0.05:
                out.append(words(rng))  # unindented text ends a section
    elif style == "NUMPYDOC":
        for _ in range(rng.randint(0, 3)):
            out += numpy_section(rng, ind)
            if rng.random() < 0.4:
                out.append("")
    else:
        for _ in range(rng.randint(0, 5)):
            out += epydoc_meta(rng, ind)
    return out


def mutate(rng, lines):
    for _ in range(rng.randint(1, 3)):
        if not lines:
            return lines
        i = rng.randrange(len(lines))
        k = rng.random()
        if k < 0.15:
            del lines[i]
        elif k < 0.27:
            lines.insert(i, lines[i])
        elif k < 0.40:
            lines[i] = rng.choice([" ", "  ", "\t", "    ", "        "]) + lines[i]
        elif k < 0.50:
            lines[i] = lines[i].lstrip()
        elif k < 0.58:
            lines[i] = lines[i].replace("    ", "\t")
        elif k < 0.66:
            lines[i] = lines[i].replace(":", "", 1)
        elif k < 0.72:
            lines[i] = lines[i].replace("-", "", 1)
        elif k < 0.80:
            cut = rng.randint(0, len(lines[i]))
            lines[i] = lines[i][:cut] + rng.choice(UNI + [":", "@", "\\", "(", ")", " :", "\t"]) + lines[i][cut:]
        elif k < 0.88:
            j = rng.randrange(len(lines))
            lines[i], lines[j] = lines[j], lines[i]
        elif k < 0.94:
            lines.insert(i, rng.choice(["", " ", "\t", U(0xA0)]))
        else:
            lines[i] = lines[i] + rng.choice([" ", "\t", "  ", U(0x2003)])
    return lines


def docstring_text(rng, style=None):
    """Return a docstring in one style (or a mix), or None or ''."""
    r = rng.random()
    if r < 0.02:
        return None
    if r < 0.04:
        return rng.choice(["", " ", "\n", "\n\n   \n", ":", "@", "Args:", "Returns\n-------", ":param x:", "\t"])
    style = style or rng.choice(STYLES)
    ind = rng.choice(["    ", "    ", "    ", "  ", "\t", "   "])
    lines = description_part(rng)
    lines += style_body(rng, style, ind)
    if rng.random() < 0.15:
        lines += style_body(rng, rng.choice(STYLES), ind)
    if rng.random() < 0.35:
        lines = mutate(rng, lines)
    if lines and rng.random() < 0.45:
        base = rng.choice(["    ", "        ", "\t", "  "])
        lines = [lines[0]] + [base + x if x else x for x in lines[1:]]
        if rng.random() < 0.5:
            lines.append(base)
    text = "\n".join(lines)
    if rng.random() < 0.25:
        text = "\n" + text
    k = rng.random()
    if k < 0.05:
        text = text.replace("\n", "\r\n")
    elif k < 0.07:
        text = text.replace("\n", "\r")
    elif k < 0.10:
        text = text.expandtabs(rng.choice([2, 4]))
    return text


def opt(rng, values, none=0.2):
    return None if rng.random() < none else rng.choice(values)


def text_value(rng):
    k = rng.random()
    if k < 0.15:
        return None
    if k < 0.22:
        return ""
    if k < 0.35:
        return words(rng) + "\n" + words(rng) + rng.choice(["", "\n", "\n\n" + words(rng), "\r\n" + words(rng)])
    return words(rng)


def meta_spec(rng):
    k = rng.choice(META_CLASSES)
    args = [rng.choice(["param", "attribute", "receives", "other_param", "returns", "yields", "raises", "warns", "examples", "notes", "see_also", "deprecation", "meta", "arg", "key"])]
    args += [rng.choice(NAMES) for _ in range(rng.choice([0, 1, 1, 2]))]
    if rng.random() < 0.04:
        args = []
    spec = {"cls": k, "args": args, "description": text_value(rng)}
    if k == "DocstringParam":
        spec.update(arg_name=opt(rng, NAMES, 0.08), type_name=opt(rng, TYPES), is_optional=rng.choice([None, True, False]), default=opt(rng, ["None", "3", "'a'", "", "x y"], 0.5))
    elif k == "DocstringReturns":
        spec.update(type_name=opt(rng, TYPES), is_generator=rng.random() < 0.3, return_name=opt(rng, NAMES, 0.6))
    elif k == "DocstringRaises":
        spec.update(type_name=opt(rng, EXC))
    elif k == "DocstringDeprecated":
        spec.update(version=opt(rng, VERSIONS))
    elif k == "DocstringExample":
        spec.update(snippet=opt(rng, [">>> f(1)", ">>> a\n>>> b", "", "x"]))
    return spec


def built_spec(rng):
    return {"style": opt(rng, STYLES, 0.15), "short": text_value(rng), "long": text_value(rng),
            "bas": rng.random() < 0.5, "bal": rng.random() < 0.5, "meta": [meta_spec(rng) for _ in range(rng.randint(0, 6))]}


def ident(rng):
    return rng.choice(["a", "b", "c", "x", "y", "name", "value", "flag", "attr_one", "_hidden", "z9"])


def attr_source(rng, n):
    """Lines of a class or module body with attribute docstrings."""
    lines = []
    for _ in range(n):
        name = ident(rng)
        k = rng.random()
        if k < 0.25:
            lines.append(f"{name}: {rng.choice(['int', 'str', 'list[int]', 'T.Optional[str]', 'dict'])} = {rng.choice(['1', repr('v'), 'None', '[1, 2]', '1 + 1', 'len(' + repr('ab') + ')'])}")
        elif k < 0.40:
            lines.append(f"{name}: {rng.choice(['int', 'str', 'bool'])}")
        elif k < 0.60:
            lines.append(f"{name} = {rng.choice(['1', repr('v'), 'None', '(1, 2)', '-2.5', 'True'])}")
        elif k < 0.67:
            lines.append(f"{name}, other = 1, 2")
        elif k < 0.72:
            lines.append(f"{name} = other = 3")
        elif k < 0.76:
            lines.append(f"{name} = 0\n{name} += 1")
        elif k < 0.80:
            lines.append(f"def {name}(self):\n    \"\"\"method doc\"\"\"\n    return 1")
        elif k < 0.84:
            lines.append("5")
        else:
            lines.append(f"{name} = 0")
        r = rng.random()
        if r < 0.65:
            doc = words(rng).replace("\\", "/").replace('"', "'")
            if rng.random() < 0.2:
                doc += "\n    " + words(rng).replace("\\", "/").replace('"', "'")
            lines.append('"""' + doc + '"""')
        elif r < 0.72:
            lines.append("b'bytes doc'")
        elif r < 0.78:
            lines.append("'''second'''\n'''third'''")
    return lines


# ---------------------------------------------------------------- widened cases (red-team finding classes)

def lone(rng):
    """One lone surrogate code point, or a high+low pair kept as two code points."""
    hi = chr(rng.choice([0xD800, 0xDBFF, rng.randint(0xD800, 0xDBFF)]))
    lo = chr(rng.choice([0xDC00, 0xDFFF, rng.randint(0xDC00, 0xDFFF)]))
    return rng.choice([hi, lo, hi + lo, hi + " ", lo + "x"])


def with_lone(rng, s, n=None):
    if not isinstance(s, str):
        return s
    for _ in range(n or rng.randint(1, 2)):
        i = rng.randint(0, len(s))
        s = s[:i] + lone(rng) + s[i:]
    return s


def surrogate_case(rng):
    """Lone surrogates inside docstring text or a built Docstring, every style, parse and compose."""
    k = rng.random()
    st = rng.choice(STYLES)
    text = with_lone(rng, docstring_text(rng, st) or "Short.\n\n" + words(rng), rng.randint(1, 3))
    if k < 0.40:
        return ["parse", rng.choice(STYLES + ["AUTO"]) if rng.random() < 0.3 else st, text]
    if k < 0.50:
        return ["module_parse", st, text]
    if k < 0.70:
        return ["roundtrip", st, text, rng.choice(RENDER), rng.choice(INDENTS), rng.choice(STYLES + ["AUTO"])]
    spec = built_spec(rng)
    for f in ("short", "long"):
        if rng.random() < 0.5:
            spec[f] = with_lone(rng, spec[f] if spec[f] is not None else words(rng))
    if not spec["meta"]:
        spec["meta"].append(meta_spec(rng))
    for m in spec["meta"]:
        for f in ("description", "arg_name", "type_name", "default", "return_name", "version", "snippet"):
            if f in m and rng.random() < 0.4:
                m[f] = with_lone(rng, m[f] if m[f] is not None else words(rng))
        if m["args"] and rng.random() < 0.3:
            i = rng.randrange(len(m["args"]))
            m["args"][i] = with_lone(rng, m["args"][i])
    return ["compose_built", spec, rng.choice(STYLES + ["AUTO"]), rng.choice(RENDER), rng.choice(INDENTS), rng.random() < 0.5]


FOLD = [U(0x130), U(0x131), U(0x17F), U(0x212A)]  # case folding differs between Python re.I and other engines


def fold_word(rng, w):
    """A keyword in odd case: upper, title, or with i/s/k swapped for a special case-folding character."""
    k = rng.random()
    if k < 0.25:
        return w
    if k < 0.40:
        return w.upper()
    if k < 0.50:
        return w.title()
    swap = {"i": [U(0x130), U(0x131)], "s": [U(0x17F)], "k": [U(0x212A)], "I": [U(0x130)], "K": [U(0x212A)]}
    return "".join(rng.choice(swap[c]) if c in swap and rng.random() < 0.6 else c for c in w)


def fold_case(rng):
    """ReST fields whose version, keyword or text holds U+0130, U+0131, U+017F or U+212A."""
    lines = ["Short " + rng.choice(FOLD) + "." if rng.random() < 0.3 else "Short.", ""]
    if rng.random() < 0.9:  # a plain deprecation field whose version holds a special character after "N."
        ver = rng.choice(["", "v", "V"]) + str(rng.randint(0, 9)) + "." + rng.choice(["", "1", "a"]) + rng.choice(FOLD + FOLD[:2]) + rng.choice(["", "0", "b"])
        lines.append(f":{rng.choice(['deprecated', 'deprecation'])}: {ver} {words(rng, 1, 3)}")
    for _ in range(rng.randint(1, 3)):
        r = rng.random()
        desc = words(rng, 1, 3) + (" " + rng.choice(FOLD) if rng.random() < 0.4 else "")
        if r < 0.55:
            ver = rng.choice(["", "", "v", "V"]) + str(rng.randint(0, 12)) + rng.choice([".", ".", ""])
            ver += "".join(rng.choice(["1", "0", "a", "b", "i", "s", "k", ".", "I", "S", "K"] + FOLD * 3) for _ in range(rng.randint(1, 4)))
            key = fold_word(rng, rng.choice(["deprecated", "deprecation"])) if rng.random() < 0.4 else rng.choice(["deprecated", "deprecation"])
            lines.append(f":{key}: {ver}" + rng.choice([" ", " ", "", "  "]) + desc)
        elif r < 0.75:
            key = fold_word(rng, rng.choice(["param", "key", "keyword", "arg", "parameter", "attribute"]))
            typ = rng.choice(["int", "str", U(0x130) + "nt", U(0x17F) + "tr", U(0x212A) + "elvin"])
            lines.append(f":{key} {typ} {rng.choice(['x', U(0x131), 'k' + U(0x212A)])}: {desc}")
        elif r < 0.90:
            key = fold_word(rng, rng.choice(["raises", "returns", "yields", "rtype", "type", "except"]))
            lines.append(f":{key}: {desc}")
        else:
            lines.append(f":{rng.choice(FOLD)}{rng.choice(['meta', 'see', ''])}: {desc}")
    if rng.random() < 0.2:
        lines.append(rng.choice(["", "    "]) + words(rng))
    text = "\n".join(lines)
    k = rng.random()
    if k < 0.70:
        return ["parse", rng.choice(["REST", "REST", "AUTO"]), text]
    if k < 0.80:
        return ["parse", "NUMPYDOC", "Short.\n\n.. deprecated:: " + "1." + rng.choice(FOLD) + "0\n    " + words(rng)]
    return ["roundtrip", "REST", text, rng.choice(RENDER), rng.choice(INDENTS), rng.choice(["REST", "AUTO", "GOOGLE"])]


# (title, strings the title matches when read as a regex)
TITLE_FORMS = [("Note.", ["NoteX", "Notes"]), ("Args?", ["Arg"]), ("A|B", ["A", "B"]), ("Notes (x)", ["Notes x"]), ("Ex*", ["E", "Exxx"]),
               ("Ar+gs", ["Arrgs"]), ("[NT]ote", ["Note", "Tote"]), ("Note(s)?", ["Note", "Notes"]), ("A.B", ["AxB", "A-B"]),
               ("Returns|Yields", ["Returns", "Yields"]), ("Args ", ["Args"]), (" Args", ["Args"]), ("Raises  ", ["Raises"]),
               ("  Todo ", ["Todo"]), ("Se+ Also", ["See Also", "Seee Also"]), ("Args|", ["Args", ""]), (".*", ["Anything", "Args"]),
               ("(", []), ("[", []), (")", []), ("*", []), ("+x", []), ("a[b", []), ("?", []), ("Ke(y", []), ("N|", ["N"])]
TITLE_META = [".", "?", "|", "(", ")", "*", "+", "[", " ", "()", "[a]", ".*"]


def odd_title(rng):
    """A section title with regex metacharacters or edge spaces, plus header strings to probe it with."""
    r = rng.random()
    if r < 0.5:
        title, hits = rng.choice(TITLE_FORMS)
        hits = list(hits)
    elif r < 0.75:  # leading or trailing blanks: the original keeps them in the regex
        base = rng.choice(["Args", "Returns", "Raises", "Note", "Custom", "Example"])
        pad = rng.choice([" ", "  ", "\t"])
        title, hits = rng.choice([base + pad, pad + base, pad + base + pad]), [base]
    else:
        base = rng.choice(["Note", "Args", "Custom", "Returns", "Todo", "Ab", "Params"])
        i = rng.randint(0, len(base))
        title, hits = base[:i] + rng.choice(TITLE_META) + base[i:], [base]
    misses = [title.strip(), title + "s", title[:-1], title.upper(), " " + title, title + " ", title.replace(" ", "")]
    return title, [title] + hits + [m for m in misses if rng.random() < 0.4]


def header_doc(rng, family, heads, colon=True):
    """A docstring with one block per (header, dash count) pair."""
    lines = ["Short."] + (["", words(rng)] if rng.random() < 0.5 else [])
    for h, dashes in heads:
        lines.append("")
        if family == "GOOGLE":
            lines.append(h + rng.choice([":", ":", "", " :"] if colon else ["", "", ":", " "]))
            for _ in range(rng.randint(1, 2)):
                lines.append("    " + rng.choice(["x: y", "body text", "a (int): d", "ValueError: bad", "int: value", "x (str, optional): z"]))
        elif rng.random() < 0.12:
            lines += [".. " + h + "::" + rng.choice([" 1.0", ""]), "    " + words(rng)]
        else:
            lines += [h + rng.choice(["", "", " "]), "-" * dashes, rng.choice(["x : int\n    d", "body", "ValueError\n    bad", ">>> 1\n1", "int\n    value"])]
    return "\n".join(lines)


NUMPY_KINDS = ["Section", "ParamSection", "RaisesSection", "ReturnsSection", "YieldsSection", "ExamplesSection", "DeprecationSection"]


def section_spec(rng, family, title):
    if family == "GOOGLE":
        return [title, rng.choice(["note", "param", "returns", "raises", "examples", "custom"]), rng.randint(0, 2)]
    return [rng.choice(NUMPY_KINDS), title, rng.choice(["notes", "param", "returns", "raises", "custom"])]


def titles_case(rng):
    """Custom GoogleParser / NumpydocParser sections whose titles are regex-like."""
    family = rng.choice(["GOOGLE", "NUMPYDOC"])
    picked = [odd_title(rng) for _ in range(rng.randint(1, 3))]
    sections = [section_spec(rng, family, t) for t, _ in picked]
    if rng.random() < 0.3:
        sections.append(section_spec(rng, family, rng.choice(["Args", "Returns", "Parameters", "Notes"])))
    extra = [section_spec(rng, family, odd_title(rng)[0]) for _ in range(rng.choice([0, 0, 1]))]
    colon = rng.random() < 0.5
    texts = []
    if family == "GOOGLE" and rng.random() < 0.6:  # title with trailing blanks, no colon, header line kept as is
        t = rng.choice(["Args", "Returns", "Raises", "Note", "Custom"]) + rng.choice([" ", "  ", "\t"])
        sections.append(section_spec(rng, family, t))
        colon = False
        texts.append("Short.\n\n" + t + "\n    " + rng.choice(["x: y", "body text", "a (int): d"]) + rng.choice(["", "\n    b: c", "\n\ntail"]))
    for _ in range(rng.randint(1, 3)):
        t, probes = rng.choice(picked)
        chosen = [t] if rng.random() < 0.5 else []
        chosen += rng.sample(probes, min(len(probes), rng.randint(1, 2)))
        heads = [(h, rng.choice([len(h), len(t)])) for h in chosen]
        texts.append(header_doc(rng, family, heads, colon))
    return ["titles", family, sections, colon, extra, texts]


def edits_case(rng):
    """Direct edits of the documented .sections dict (no add_section), add_section, and parse in between."""
    family = rng.choice(["GOOGLE", "NUMPYDOC"])
    titles = ["Custom", "Args", "Returns", "Notes", "Raises", "Extra", "Parameters", "Examples"]
    ops, used = [], ["Custom"]
    for _ in range(rng.randint(1, 4)):
        r = rng.random()
        t = rng.choice(titles)
        used.append(t)
        if r < 0.45:
            if rng.random() < 0.6:  # a title the parser does not know yet: the original keeps its old compiled titles
                t = used[-1] = rng.choice(["Custom", "Extra", "Notes", "Todo"])
            ops.append(["set", t, section_spec(rng, family, t if rng.random() < 0.8 else rng.choice(titles))])
        elif r < 0.65:
            ops.append(["del", t])
        else:
            ops.append(["add", section_spec(rng, family, t)])
        if rng.random() < 0.75:
            heads = [t] + rng.sample(used, 1)
            ops.append(["parse", header_doc(rng, family, [(h, len(h)) for h in heads])])
    if ops[-1][0] != "parse":
        ops.append(["parse", header_doc(rng, family, [(h, len(h)) for h in rng.sample(used, min(len(used), 2))])])
    return ["sections_edit", family, rng.random() < 0.7, ops]


def widened(rng):
    k = rng.random()
    if k < 0.24:
        return surrogate_case(rng)
    if k < 0.42:
        return fold_case(rng)
    if k < 0.72:
        return titles_case(rng)
    return edits_case(rng)


def gen(rng):
    # About 12.5% of cases are widened cases. The pick reads low bits of the first draw and then restores the
    # state, so every other case is byte-identical to the cases before the widening.
    state = rng.getstate()
    if int(rng.random() * 2 ** 53) % 1000 < 125:
        return widened(rng)
    rng.setstate(state)
    k = rng.random()
    if k < 0.30:
        return ["parse", rng.choice(STYLES + ["AUTO", "AUTO"]), docstring_text(rng)]
    if k < 0.40:
        return ["module_parse", rng.choice(STYLES), docstring_text(rng)]
    if k < 0.58:
        return ["roundtrip", rng.choice(STYLES + ["AUTO"]), docstring_text(rng), rng.choice(RENDER), rng.choice(INDENTS), rng.choice(STYLES + ["AUTO", "AUTO"])]
    if k < 0.72:
        return ["compose_built", built_spec(rng), rng.choice(STYLES + ["AUTO", "AUTO"]), rng.choice(RENDER), rng.choice(INDENTS), rng.random() < 0.5]
    if k < 0.77:
        titles = rng.sample(GOOGLE_TITLES + ["Note", "Todo", "ARGS", "Desc", "Args"], rng.randint(0, 5))
        sections = [[t, rng.choice(["param", "attribute", "raises", "returns", "yields", "examples", "note", "key", "except"]), rng.randint(0, 2)] for t in titles]
        extra = [[rng.choice(["Note", "Args", "Todo", "Returns", "Warning"]), rng.choice(["note", "param", "returns", "raises"]), rng.randint(0, 2)] for _ in range(rng.choice([0, 0, 1, 2]))]
        return ["google_parser", sections, rng.random() < 0.7, extra, docstring_text(rng, "GOOGLE" if rng.random() < 0.8 else None)]
    if k < 0.81:
        kinds = ["Section", "ParamSection", "RaisesSection", "ReturnsSection", "YieldsSection", "ExamplesSection", "DeprecationSection"]
        titles = ["Meta", "Meta1", "Parameters", "Notes", "Custom Things", "Returns", "deprecated", "Examples"]
        sections = [[rng.choice(kinds), rng.choice(titles), rng.choice(["meta", "param", "returns", "raises", "x"])] for _ in range(rng.choice([0, 0, 1, 2, 3]))]
        extra = [[rng.choice(kinds), rng.choice(titles), rng.choice(["meta", "param", "note"])] for _ in range(rng.choice([0, 0, 1, 2]))]
        text = docstring_text(rng, "NUMPYDOC")
        if text and rng.random() < 0.5:
            t = rng.choice(titles)
            text += "\n\n" + t + "\n" + "-" * len(t) + "\n" + rng.choice(["a : int\n    d", "free text", "x\ny", ">>> 1\n1"])
        return ["numpy_parser", sections, extra, text]
    if k < 0.87:
        return ["from_object", rng.choice(["class", "class", "module", "function", "class_no_source"]), docstring_text(rng),
                attr_source(rng, rng.randint(0, 5)), rng.choice(STYLES + ["AUTO", "AUTO"]), rng.randint(0, 10 ** 9)]
    if k < 0.92:
        funcs = []
        for _ in range(rng.randint(0, 3)):
            funcs.append([rng.sample(["a", "b", "c", "d", "e", "f"], rng.randint(0, 4)), docstring_text(rng, rng.choice(["REST", "REST", "GOOGLE"]))])
        target = [rng.sample(["a", "b", "c", "d", "e", "f", "g"], rng.randint(0, 6)), docstring_text(rng, rng.choice(["REST", "REST", "GOOGLE", "NUMPYDOC"]))]
        exclude = rng.sample(META_CLASSES, rng.choice([0, 0, 1, 2]))
        return ["combine", funcs, target, exclude, rng.choice(STYLES + ["AUTO", "AUTO"]), rng.choice(RENDER)]
    if k < 0.95:
        name = rng.choice(["GOOGLE_TYPED_ARG_REGEX", "GOOGLE_ARG_DESC_REGEX", "MULTIPLE_PATTERN", "KV_REGEX", "PARAM_KEY_REGEX", "PARAM_OPTIONAL_REGEX",
                           "PARAM_DEFAULT_REGEX", "PARAM_DEFAULT_REGEX_IN_DESC", "RETURN_KEY_REGEX"])
        subject = rng.choice([words(rng), rng.choice(NAMES) + " : " + rng.choice(TYPES), rng.choice(NAMES) + " (" + rng.choice(TYPES) + ")", rng.choice(TYPES), words(rng) + ". Defaults to 3."])
        return ["regex", name, subject]
    if k < 0.97:
        return ["attrdoc", attr_source(rng, rng.randint(1, 5))]
    if k < 0.985:
        return ["call", rng.choice(["parse_kw", "parse_pos", "compose_kw", "compose_pos", "module_compose_kw", "parse_obj_kw", "google_kw", "numpy_kw"]), docstring_text(rng), rng.choice(STYLES), rng.choice(RENDER), rng.choice(INDENTS)]
    return ["surface", rng.choice(["enums", "all", "keywords", "sections", "numpy_sections", "classes"]), words(rng)]


# ---------------------------------------------------------------- running

def build(dp, spec):
    from docstring_parser import common

    doc = common.Docstring(style=None if spec["style"] is None else dp.DocstringStyle[spec["style"]])
    doc.short_description = spec["short"]
    doc.long_description = spec["long"]
    doc.blank_after_short_description = spec["bas"]
    doc.blank_after_long_description = spec["bal"]
    for m in spec["meta"]:
        cls = getattr(common, m["cls"])
        kw = {k: v for k, v in m.items() if k != "cls"}
        doc.meta.append(cls(**kw))
    return doc


def fake_module(source, name, doc):
    import linecache
    import sys
    import types

    filename = f"<docstring-fuzz-{name}>"
    linecache.cache[filename] = (len(source), None, source.splitlines(True), filename)
    mod = types.ModuleType(name, doc)
    mod.__file__ = filename
    sys.modules[name] = mod
    exec(compile(source, filename, "exec"), mod.__dict__)
    return mod, filename


def linecache_drop(filename):
    import linecache

    linecache.cache.pop(filename, None)


def drop_module(name, filename):
    import linecache
    import sys

    sys.modules.pop(name, None)
    linecache.cache.pop(filename, None)


def run(case):
    import docstring_parser as dp
    from docstring_parser import attrdoc, common, epydoc, google, numpydoc, parser, rest, util

    mods = {"REST": rest, "GOOGLE": google, "NUMPYDOC": numpydoc, "EPYDOC": epydoc}
    style = lambda s: dp.DocstringStyle[s]  # noqa: E731
    name = case[0]
    if name == "parse":
        if case[1] == "AUTO" and case[2] is not None and len(case[2]) % 2:
            return dp.parse(case[2])
        return dp.parse(case[2], style(case[1]))
    if name == "module_parse":
        return mods[case[1]].parse(case[2])
    if name == "roundtrip":
        _, st, text, rs, indent, out_style = case
        first = dp.parse(text, style=style(st))
        composed = dp.compose(first, style=style(out_style), rendering_style=dp.RenderingStyle[rs], indent=indent)
        back_style = first.style if out_style == "AUTO" else style(out_style)
        try:
            again = dp.parse(composed, style=back_style)
        except Exception as exc:
            again = ["exc", type(exc).__name__]
        return [first, composed, again]
    if name == "compose_built":
        _, spec, st, rs, indent, via_module = case
        doc = build(dp, spec)
        if via_module and st != "AUTO":
            text = mods[st].compose(doc, rendering_style=dp.RenderingStyle[rs], indent=indent)
        else:
            text = dp.compose(doc, style(st), dp.RenderingStyle[rs], indent)
        return [text, doc]
    if name == "google_parser":
        _, sections, colon, extra, text = case
        secs = [google.Section(t, k, google.SectionType(ty)) for t, k, ty in sections]
        p = google.GoogleParser(secs or None, title_colon=colon)
        for t, k, ty in extra:
            p.add_section(google.Section(t, k, google.SectionType(ty)))
        return [list(p.sections), [list(s) for s in p.sections.values()], p.title_colon, p.parse(text)]
    if name == "numpy_parser":
        _, sections, extra, text = case
        secs = [getattr(numpydoc, kind)(t, k) for kind, t, k in sections]
        p = numpydoc.NumpydocParser(secs or None)
        for kind, t, k in extra:
            p.add_section(getattr(numpydoc, kind)(t, k))
        return [[[type(s).__name__, s.title, s.key, s.title_pattern] for s in p.sections.values()], p.parse(text)]
    if name == "from_object":
        _, kind, doc, body, st, tag = case
        modname = f"docstring_fuzz_mod_{tag}"
        if kind == "module":
            head = ([repr(doc)] if doc is not None else []) + ["import typing as T"] + body
            source = "\n".join(head) + "\n"
            mod, fn = fake_module(source, modname, doc)
            try:
                return dp.parse_from_object(mod, style=style(st))
            finally:
                drop_module(modname, fn)
        if kind == "function":
            ns = {}
            exec("def f(a, b=1):\n    pass\n", ns)
            ns["f"].__doc__ = doc
            return parser.parse_from_object(ns["f"], style(st))
        inner = ["    " + line.replace("\n", "\n    ") for line in body] or ["    pass"]
        source = "import typing as T\n\nclass K:\n" + ("    " + repr(doc) + "\n" if doc is not None else "") + "\n".join(inner) + "\n"
        mod, fn = fake_module(source, modname, None)
        if kind == "class_no_source":  # module known, source gone: inspect.getsource raises OSError
            linecache_drop(fn)
        try:
            return dp.parse_from_object(mod.K, style=style(st))
        finally:
            drop_module(modname, fn)
    if name == "combine":
        _, funcs, target, exclude, st, rs = case
        others = []
        for params, doc in funcs:
            ns = {}
            exec(f"def f({', '.join(params)}):\n    pass\n", ns)
            ns["f"].__doc__ = doc
            others.append(ns["f"])
        ns = {}
        exec(f"def g({', '.join(target[0])}):\n    pass\n", ns)
        g = ns["g"]
        g.__doc__ = target[1]
        deco = util.combine_docstrings(*others, exclude=[getattr(common, c) for c in exclude], style=style(st), rendering_style=dp.RenderingStyle[rs])
        out = deco(g)
        return [out is g, g.__doc__]
    if name == "regex":
        pat = getattr(google, case[1], None) or getattr(numpydoc, case[1])
        m, s = pat.match(case[2]), pat.search(case[2])
        return [pat.pattern, pat.flags, None if m is None else [m.span(), m.groups(), m.groupdict()], None if s is None else [s.span(), s.groups()]]
    if name == "attrdoc":
        import ast

        source = "import typing as T\n" + "\n".join(case[1]) + "\n"
        tree = ast.parse(source)
        out = []
        for node in tree.body:
            out.append([attrdoc.ast_is_literal_str(node), attrdoc.ast_get_attribute(node)])
            if isinstance(node, (ast.Expr, ast.Assign, ast.AnnAssign)) and getattr(node, "value", None) is not None:
                out.append([attrdoc.ast_unparse(node.value), repr(attrdoc.ast_get_constant_value(node.value)) if hasattr(node.value, "value") else None])
        v = attrdoc.AttributeDocstrings()
        v.attr_docs, v.prev_attr = {}, None
        v.visit(tree)
        out.append(v.attr_docs)
        doc = common.Docstring()
        doc.meta.append(common.DocstringParam(["param", "a"], "x", "a", None, None, None))
        mod, fn = fake_module(source, "docstring_fuzz_attr", None)
        try:
            out.append(attrdoc.AttributeDocstrings().get_attr_docs(mod))
            attrdoc.add_attribute_docstrings(mod, doc)
        finally:
            drop_module("docstring_fuzz_attr", fn)
        out.append(doc)
        return out
    if name == "call":
        _, shape, text, st, rs, indent = case
        if shape == "parse_kw":
            return dp.parse(text=text, style=style(st))
        if shape == "parse_pos":
            return parser.parse(text, style(st))
        doc = dp.parse(text, style(st))
        if shape == "compose_kw":
            return dp.compose(docstring=doc, style=style(st), rendering_style=dp.RenderingStyle[rs], indent=indent)
        if shape == "compose_pos":
            return parser.compose(doc, dp.DocstringStyle.AUTO, dp.RenderingStyle[rs])
        if shape == "module_compose_kw":
            return mods[st].compose(docstring=doc, rendering_style=dp.RenderingStyle[rs], indent=indent)
        if shape == "parse_obj_kw":
            ns = {}
            exec("def h():\n    pass\n", ns)
            ns["h"].__doc__ = text
            return dp.parse_from_object(obj=ns["h"], style=style(st))
        if shape == "google_kw":
            return google.GoogleParser(sections=None, title_colon=False).parse(text=text)
        return numpydoc.NumpydocParser(sections=None).parse(text=text)
    if name in ("titles", "sections_edit"):
        family = case[1]
        if family == "GOOGLE":
            mk = lambda s: google.Section(s[0], s[1], google.SectionType(s[2]))  # noqa: E731
            listing = lambda p: [list(p.sections), [list(s) for s in p.sections.values()]]  # noqa: E731
        else:
            mk = lambda s: getattr(numpydoc, s[0])(s[1], s[2])  # noqa: E731
            listing = lambda p: [list(p.sections), [[type(s).__name__, s.title, s.key] for s in p.sections.values()]]  # noqa: E731

        def attempt(fn):
            try:
                return fn()
            except Exception as exc:
                return ["exc", type(exc).__name__]

        if name == "titles":
            _, _, sections, colon, extra, texts = case
            secs = [mk(s) for s in sections]
            p = google.GoogleParser(secs, title_colon=colon) if family == "GOOGLE" else numpydoc.NumpydocParser(secs)
            out = [attempt(lambda: p.add_section(mk(s))) for s in extra]
            out += [attempt(lambda: p.parse(t)) for t in texts]
            return [listing(p), out]
        _, _, colon, ops = case
        p = google.GoogleParser(title_colon=colon) if family == "GOOGLE" else numpydoc.NumpydocParser()
        out = []
        for op in ops:
            if op[0] == "set":
                p.sections[op[1]] = mk(op[2])
            elif op[0] == "del":
                if op[1] in p.sections:
                    del p.sections[op[1]]
            elif op[0] == "add":
                out.append(attempt(lambda: p.add_section(mk(op[1]))))
            else:
                out.append(attempt(lambda: p.parse(op[1])))
        return [listing(p), out]
    what = case[1]
    if what == "enums":
        return [[(m.name, m.value) for m in dp.DocstringStyle], [(m.name, m.value) for m in dp.RenderingStyle], dp.Style is dp.DocstringStyle,
                [(m.name, int(m)) for m in google.SectionType], issubclass(dp.ParseError, RuntimeError), dp.DocstringStyle(255).name]
    if what == "all":
        return [list(dp.__all__), [n for n in dp.__all__ if getattr(dp, n, None) is None], dp.parse is parser.parse, dp.compose is parser.compose, dp.combine_docstrings is util.combine_docstrings]
    if what == "keywords":
        return [sorted(getattr(common, n)) for n in ("PARAM_KEYWORDS", "RAISES_KEYWORDS", "DEPRECATION_KEYWORDS", "RETURNS_KEYWORDS", "YIELDS_KEYWORDS", "EXAMPLES_KEYWORDS")]
    if what == "sections":
        return [[s.title, s.key, s.type, type(s).__name__, isinstance(s, tuple)] for s in google.DEFAULT_SECTIONS]
    if what == "numpy_sections":
        out = []
        for s in numpydoc.DEFAULT_SECTIONS:
            out.append([type(s).__name__, s.title, s.key, s.title_pattern, list(s.parse(case[2] + "\n    more\nkey : int\n    d"))])
        return out
    m = common.DocstringReturns(["returns"], "d", "int", False)
    return [m, common.DocstringMeta(["x"], None), common.DocstringExample(["examples"], "s", "d"), common.Docstring(), common.Docstring(dp.DocstringStyle.REST).description,
            [c.__name__ for c in common.DocstringParam.__mro__]]


# ---------------------------------------------------------------- canonical form

def _generic(value):
    done = canon(value)
    if done is not None:
        return done
    name = type(value).__name__
    if isinstance(value, (list, tuple)):
        return [name, [_generic(v) for v in value]]
    if isinstance(value, dict):
        return [name, [[_generic(k), _generic(v)] for k, v in value.items()]]
    return [name, repr(value)]


def _mro(value):
    return [c.__name__ for c in type(value).__mro__ if c is not object]


def _get(obj, attr):
    try:
        return _generic(getattr(obj, attr))
    except Exception as exc:  # a missing attribute is behavior too
        return ["<raises>", type(exc).__name__]


def _meta(value):
    return ["meta", _mro(value), [_get(value, a) for a in META_ATTRS]]


def canon(value):
    if isinstance(value, enum.Enum):
        return ["enum", type(value).__name__, value.name, repr(value.value)]
    if isinstance(value, re.Pattern):
        return ["Pattern", value.pattern, value.flags]
    if type(value).__name__ == "Docstring" or (hasattr(value, "meta") and hasattr(value, "short_description")):
        try:
            metas = list(value.meta)
        except Exception as exc:
            metas = []
            meta_form = ["<raises>", type(exc).__name__]
        else:
            meta_form = [type(value.meta).__name__, [_generic(m) for m in metas]]

        def ref(item):
            for i, m in enumerate(metas):
                if m is item:
                    return i
            return _generic(item)

        def prop(attr, many):
            try:
                got = getattr(value, attr)
            except Exception as exc:
                return ["<raises>", type(exc).__name__]
            if many:
                return [type(got).__name__, [ref(x) for x in got]]
            return None if got is None else ["one", ref(got)]

        fields = [_get(value, a) for a in ("short_description", "long_description", "blank_after_short_description", "blank_after_long_description", "style", "description")]
        props = [prop("params", True), prop("raises", True), prop("returns", False), prop("many_returns", True), prop("deprecation", False), prop("examples", True)]
        return ["Docstring", _mro(value), fields, meta_form, props]
    if type(value).__name__ in META_CLASSES:
        return _meta(value)
    return None
