"""Differential fuzz for jmespath 1.1.0.

gen(rng) builds one JSON-friendly case without touching the library. run(case)
executes it against whatever `jmespath` is installed and returns one compact
JSON string. Every step is ["ok", value] or an exception record. Values are
type-tagged ([type name, repr or items]), so int, float, bool, dict and
OrderedDict never compare equal by accident.

Exception records hold the class name, the class hierarchy and, for the
library's own exceptions (JMESPathError and its subclasses), str() and every
documented attribute (expression, lex_position, token_value, token_type, msg,
lexer_position, lexer_value, message, the arity fields, the type fields, args).
For other exceptions (TypeError from comparing a string with a number,
ValueError from a zero slice step, OverflowError from ceil of infinity) only
the class is recorded, because their message comes from the Python runtime.
Object addresses ("<x.Y object at 0x...>") are reduced to "<Y object>".

Case kinds:
  expr       one generated expression (grammar of the language, then often
             mutated): the lexer's token stream (prefix and error included),
             jmespath.compile with its warnings, the AST (repr of parsed),
             the cache identity of a second compile, search on several
             documents with several options (dict_cls, OrderedDict input,
             custom function classes from a fixed table), jmespath.search,
             and sometimes the Graphviz rendering.
  call       Functions().call_function(name, args) with JSON arguments.
  cache      purge, then fill the parser cache past its size limit and check
             which expressions are still cached (by object identity).
  custom     a custom Functions subclass built from the table, its
             FUNCTION_TABLE, and searches that use it.
  exc        each exception class built directly, its attributes and str().
  ast        jmespath.ast node constructors and TreeInterpreter on hand-built
             nodes.
  graphviz   one GraphvizVisitor reused for two trees (it keeps its lines and
             counter between calls).
  constants  version, public class constants and tables.

Determinism: the parser cache in 1.1.0 is a class-level dict that evicts the
oldest entry (first key) when it holds _MAX_SIZE entries; there is no random
choice. Its state carries from case to case in one process, so a cache hit
(no second PendingDeprecationWarning, same object from compile) is part of
the behavior under test. Cases run in the same order for every arm.
"""
import hashlib
import json
import re
import types
import warnings
from collections import OrderedDict

KEYS = ["a", "b", "c", "foo", "bar", "baz", "name", "age", "tags", "items", "id", "price", "x", "y", "true", "null", "_k", "K9", "a_b"]
QKEYS = ["a b", "", "1", "a.b", 'q"t', "it's", "back" + chr(92) + "slash", chr(0xE9), "caf" + chr(0xE9), chr(0x4E2D) + chr(0x6587),
         chr(0x1F600), "tab" + chr(9) + "x", "-", "*", "@", "nl" + chr(10), "[0]", "a" + chr(0x301), "`"]
ALLKEYS = KEYS + QKEYS
NUMKEYS = ["age", "price", "x", "y", "id"]
STRKEYS = ["name", "foo", "bar", "id"]
ARRKEYS = ["tags", "items", "a", "b"]
STRINGS = ["", "a", "foo", "bar", "Bar", "abc", "a b", "12", " 12 ", "1_000", "1e3", "-0", "0x10", "nan", "Infinity", "1.5", ".5",
           "5.", "+3", chr(0x663), "-", "true", "null", chr(0xE9), "z" + chr(0x1F600), chr(0x4E2D), "aaa", "foobar", "barfoo", "ab",
           "ba", "B", "a`b", "it's", "x" + chr(0) + "y", chr(0x130), "SS" + chr(0xDF)]
INTS = [0, 0, 1, 1, -1, 2, 3, 5, 10, 18, 42, 100, -7, 2 ** 31, 2 ** 63, 2 ** 64 + 1, -2 ** 70, 10 ** 20]
FLOATS = [0.0, -0.0, 0.5, 1.0, 1.5, -1.5, 2.5, 3.0, 1e308, -1e-300, 1e-7, 123.456, 17.999, -2.5]
FUNCS = {  # name: argument kinds; '*' marks a variadic tail
    "abs": ["num"], "avg": ["arr_num"], "ceil": ["num"], "contains": ["arr_or_str", "any"], "ends_with": ["str", "str"],
    "floor": ["num"], "join": ["str", "arr_str"], "keys": ["obj"], "length": ["len"], "map": ["expref", "arr"],
    "max": ["arr_ns"], "max_by": ["arr", "expref_ns"], "merge": ["obj", "*obj"], "min": ["arr_ns"], "min_by": ["arr", "expref_ns"],
    "not_null": ["any", "*any"], "reverse": ["arr_or_str"], "sort": ["arr_ns"], "sort_by": ["arr", "expref_ns"],
    "starts_with": ["str", "str"], "sum": ["arr_num"], "to_array": ["any"], "to_number": ["any"], "to_string": ["any"],
    "type": ["any"], "values": ["obj"],
}
CUSTOM = {  # custom functions: name -> (signature, body name)
    "add2": ([{"types": ["number"]}, {"types": ["number"]}], "add"),
    "length": ([{"types": ["string", "array", "object", "null"]}], "length0"),
    "first": ([{"types": ["array"]}], "first"),
    "concat": ([{"types": ["string"], "variadic": True}], "concat"),
    "upper": ([{"types": ["string"]}], "upper"),
    "kind": ([{"types": []}], "kind"),
    "twice": ([{"types": ["expref"]}, {"types": ["array"]}], "twice"),
    "pick": ([{"types": ["array-number", "array-string"]}, {"types": ["number"]}], "pick"),
    "nosig": (None, "first"),
}
CUSTOM_ARGS = {"add2": ["num", "num"], "length": ["any"], "first": ["arr"], "concat": ["str", "*str"], "upper": ["str"],
               "kind": ["any"], "twice": ["expref", "arr"], "pick": ["arr_ns", "num"], "nosig": ["arr"]}
CMPS = ["==", "!=", "<", "<=", ">", ">="]
BINOPS = ["||", "&&", "|", "==", "!=", "<", "<=", ">", ">="]
JUNK = "[]{}().,:|&!=<>*@`'" + '"' + "?-0123456789 \tab_" + chr(0xE9) + chr(92)
BS = chr(92)
ADDRESS = re.compile(r"<(?:[\w.]+\.)?(\w+) object at 0x[0-9a-fA-F]+>")


# ---------------------------------------------------------------- data

def scalar(rng):
    r = rng.random()
    if r < 0.35:
        return rng.choice(INTS) if rng.random() < 0.3 else rng.randint(-5, 50)
    if r < 0.5:
        return rng.choice(FLOATS) if rng.random() < 0.6 else round(rng.uniform(-50, 50), rng.choice([0, 1, 2]))
    if r < 0.6:
        return rng.random() < 0.5
    if r < 0.67:
        return None
    return rng.choice(STRINGS)


def typed(rng, kind):
    if kind == "num":
        return rng.randint(0, 60) if rng.random() < 0.6 else rng.choice([0, 1, 0, 1, 1.0, 0.0] + INTS + FLOATS)
    if kind == "str":
        return rng.choice(STRINGS)
    if kind == "arr_num":
        return [typed(rng, "num") for _ in range(rng.randint(0, 5))]
    if kind == "arr_str":
        return [rng.choice(STRINGS) for _ in range(rng.randint(0, 5))]
    return scalar(rng)


def record(rng, keys, kinds):
    out = {}
    for key in keys:
        if rng.random() < 0.08:
            continue  # a missing field
        kind = kinds[key] if rng.random() < 0.85 else rng.choice(["num", "str", "any", "arr_num", "arr_str"])
        out[key] = typed(rng, kind)
    if rng.random() < 0.15:
        out[rng.choice(ALLKEYS)] = gen_value(rng, 1)
    return out


def gen_value(rng, depth):
    r = rng.random()
    if depth <= 0 or r < 0.35:
        return scalar(rng) if rng.random() < 0.8 else typed(rng, rng.choice(["arr_num", "arr_str"]))
    if r < 0.62:
        keys = rng.sample(KEYS, rng.randint(1, 4)) + ([rng.choice(QKEYS)] if rng.random() < 0.15 else [])
        return {k: gen_value(rng, depth - 1) for k in keys}
    if r < 0.8:
        return [gen_value(rng, depth - 1) for _ in range(rng.choice([0, 1, 2, 3, 4]))]
    keys = rng.sample(KEYS, rng.randint(1, 4))
    for k in rng.sample(NUMKEYS, 1) + rng.sample(STRKEYS, 1) + (["tags"] if rng.random() < 0.4 else []):
        if k not in keys:
            keys.append(k)
    kinds = {k: ("num" if k in NUMKEYS else "str" if k in STRKEYS else "arr_str" if k == "tags" else rng.choice(["num", "str", "any", "arr_num"])) for k in keys}
    rows = [record(rng, keys, kinds) for _ in range(rng.choice([0, 1, 2, 3, 3, 4, 5]))]
    if depth > 1 and rng.random() < 0.3:
        for row in rows:
            row["items"] = [record(rng, ["id", "price", "name"], {"id": "num", "price": "num", "name": "str"}) for _ in range(rng.randint(0, 3))]
    return rows


def gen_doc(rng):
    r = rng.random()
    if r < 0.75:
        keys = rng.sample(KEYS, rng.randint(2, 6)) + ([rng.choice(QKEYS)] if rng.random() < 0.2 else [])
        return {k: gen_value(rng, rng.choice([1, 1, 2, 2, 3])) for k in keys}
    if r < 0.93:
        return gen_value(rng, 2)
    return scalar(rng)


# ---------------------------------------------------------------- expressions

def quote(rng, key):
    body = json.dumps(key, ensure_ascii=rng.random() < 0.4)[1:-1]
    if rng.random() < 0.1:
        cut = rng.randint(0, len(body))
        if 0 < cut and body[cut - 1] == BS:
            cut -= 1
        esc = rng.choice(["n", "t", "/", BS, '"', "b", "f", "r", "u00e9", "u4e2d", "ud83d" + BS + "ude00", "ud800", "x", "u12", "a", "'", "`"])
        body = body[:cut] + BS + esc + body[cut:]
    return '"' + body + '"'


def ident(rng):
    r = rng.random()
    if r < 0.78:
        return rng.choice(KEYS)
    return quote(rng, rng.choice(ALLKEYS if r < 0.92 else KEYS))


def literal(rng):
    r = rng.random()
    if r < 0.12:  # legacy forms: not JSON, so read as a string with a warning (or a lexer error)
        text = rng.choice(["foo", " foo", "foo bar", "[1,2", "{a", "a" + BS + "`b", "", "  ", "foo\"bar", "1 2", "tru", BS + "n",
                           "a" + BS + "q", chr(0xE9)])
    elif r < 0.22:
        text = rng.choice(["NaN", "Infinity", "-Infinity", "1e400", "-0", "-0.0", "123456789012345678901234567890", "1.5e-10", "0.1",
                           " 3", "true ", "\"\"", "[]", "{}", "null", "1E2", "-1", "01", "1.", "[1,]", "\"a\" \"b\""])
    else:
        value = gen_value(rng, rng.choice([0, 0, 1, 2]))
        text = json.dumps(value, ensure_ascii=rng.random() < 0.5, separators=rng.choice([(",", ":"), (", ", ": ")]))
        text = text.replace("`", BS + "`")
        if rng.random() < 0.1:
            text = " " + text + " "
    return "`" + text + "`"


def raw_string(rng):
    text = rng.choice(STRINGS + ["foo", "bar", "a", "x"])
    if rng.random() < 0.15:
        text += rng.choice([BS + "'", BS + BS, BS + "n", BS, "'"])
    text = text.replace("'", BS + "'") if rng.random() < 0.9 else text
    return "'" + text + "'"


def number(rng):
    return str(rng.choice([0, 0, 1, 2, -1, -2, 3, 5, -5, 10, 100, -100, 2 ** 64, -0]) if rng.random() < 0.95 else rng.choice(["-0", "007", "-"]))


def slice_text(rng):
    parts = [rng.choice(["", "", number(rng)]) for _ in range(3)]
    form = rng.random()
    if form < 0.4:
        return "[" + parts[0] + ":" + parts[1] + "]"
    if form < 0.9:
        return "[" + parts[0] + ":" + parts[1] + ":" + parts[2] + "]"
    return "[" + ":".join(parts + [number(rng)][: rng.randint(0, 1)]) + ":]"


def arg_for(rng, kind, d, custom):
    if kind.startswith("*"):
        kind = kind[1:]
    if kind == "num":
        return rng.choice([rng.choice(NUMKEYS), "`" + str(rng.choice([0, 1, 2, -3, 2.5, -0.5, 1e308, 10])) + "`", "length(" + rng.choice(ARRKEYS) + ")", "@", expr(rng, d - 1, custom)])
    if kind == "str":
        return rng.choice([raw_string(rng), rng.choice(STRKEYS), "`\"" + rng.choice(["a", "foo", ""]) + "\"`", "to_string(" + rng.choice(NUMKEYS) + ")", expr(rng, d - 1, custom)])
    if kind in ("arr_num", "arr_str", "arr_ns"):
        sub = kind if kind != "arr_ns" else rng.choice(["arr_num", "arr_str"])
        field = rng.choice(NUMKEYS if sub == "arr_num" else STRKEYS)
        return rng.choice(["`" + json.dumps(typed(rng, sub)) + "`", rng.choice(ARRKEYS) + "[*]." + field, "@[*]." + field, "*." + field,
                           rng.choice(ARRKEYS), "@", expr(rng, d - 1, custom)])
    if kind == "arr":
        return rng.choice([rng.choice(ARRKEYS), "@", "*", rng.choice(ARRKEYS) + "[?" + cond(rng, d - 1, custom) + "]", "`[]`", expr(rng, d - 1, custom)])
    if kind == "arr_or_str":
        return arg_for(rng, rng.choice(["arr", "str", "arr_str"]), d, custom)
    if kind == "len":
        return arg_for(rng, rng.choice(["arr", "str", "obj", "num"]), d, custom)
    if kind == "obj":
        return rng.choice(["@", rng.choice(KEYS), "{" + ident(rng) + ": " + expr(rng, d - 1, custom) + "}", "`" + json.dumps(gen_value(rng, 1)) + "`", expr(rng, d - 1, custom)])
    if kind in ("expref", "expref_ns"):
        target = rng.choice(NUMKEYS + STRKEYS) if kind == "expref_ns" and rng.random() < 0.7 else expr(rng, d - 1, custom)
        return "&" + target
    return expr(rng, d - 1, custom)


def call(rng, d, custom):
    pool = list(FUNCS) + (list(CUSTOM) * 2 if custom else [])
    name = rng.choice(pool)
    kinds = CUSTOM_ARGS[name] if custom and name in CUSTOM and (name not in FUNCS or rng.random() < 0.7) else FUNCS.get(name) or CUSTOM_ARGS[name]
    args = []
    for kind in kinds:
        if kind.startswith("*"):
            for _ in range(rng.choice([0, 0, 1, 2, 3])):
                args.append(arg_for(rng, kind, d, custom))
        else:
            args.append(arg_for(rng, kind, d, custom))
    if rng.random() < 0.08:  # wrong arity
        if args and rng.random() < 0.5:
            args.pop(rng.randrange(len(args)))
        else:
            args.insert(rng.randint(0, len(args)), arg_for(rng, "any", d, custom))
    if rng.random() < 0.03:
        name = rng.choice(["bogus", "lengthx", "Length", "_func_abs", "sort_by_", "to-string"])
    return name + "(" + rng.choice([",", ", ", " ,"]).join(args) + ")"


def cond(rng, d, custom):
    r = rng.random()
    if r < 0.07:  # 0 and 1 against booleans, on either side: the special case in _equals
        pool = ["`0`", "`1`", "`1.0`", "`0.0`", "`-0.0`", "`true`", "`false`", "`2`", rng.choice(NUMKEYS), "`[1]`", "`[true]`", "`{\"a\": 0}`"]
        return rng.choice(pool) + rng.choice([" == ", " != ", "=="]) + rng.choice(pool)
    if r < 0.45:
        left = rng.choice([rng.choice(NUMKEYS + STRKEYS), "@", ident(rng), "length(" + rng.choice(ARRKEYS + STRKEYS) + ")"])
        right = rng.choice([literal(rng), raw_string(rng), rng.choice(NUMKEYS + STRKEYS), "`" + str(rng.randint(-1, 40)) + "`"])
        return left + rng.choice(["", " "]) + rng.choice(CMPS) + rng.choice(["", " "]) + right
    if r < 0.6:
        return cond(rng, d - 1, custom) + rng.choice([" && ", " || ", "&&", "||"]) + cond(rng, d - 1, custom)
    if r < 0.68:
        return "!" + rng.choice([ident(rng), "(" + cond(rng, d - 1, custom) + ")"])
    if r < 0.8:
        return rng.choice(["contains(tags, " + raw_string(rng) + ")", "starts_with(name, " + raw_string(rng) + ")", "contains(@, " + literal(rng) + ")",
                           "ends_with(" + rng.choice(STRKEYS) + ", " + raw_string(rng) + ")"])
    return expr(rng, d - 1, custom)


def leaf(rng):
    r = rng.random()
    if r < 0.55:
        return ident(rng)
    if r < 0.65:
        return "@"
    if r < 0.8:
        return literal(rng)
    if r < 0.9:
        return raw_string(rng)
    if r < 0.95:
        return "*"
    return rng.choice(["[]", "[*]", "[0]", "[-1]", "[1:]", "[::-1]"])


def postfix(rng, base, d, custom):
    r = rng.random()
    if r < 0.25:
        return base + "." + ident(rng)
    if r < 0.32:
        return base + ".*"
    if r < 0.4:
        return base + "[*]"
    if r < 0.47:
        return base + "[]"
    if r < 0.57:
        return base + "[" + number(rng) + "]"
    if r < 0.65:
        return base + slice_text(rng)
    if r < 0.78:
        return base + "[?" + cond(rng, d - 1, custom) + "]"
    if r < 0.85:
        return base + ".[" + ", ".join(expr(rng, d - 1, custom) for _ in range(rng.randint(1, 3))) + "]"
    if r < 0.93:
        return base + "." + multi_hash(rng, d, custom)
    return base + "." + call(rng, d - 1, custom)


def multi_hash(rng, d, custom):
    pairs = [ident(rng) + rng.choice([": ", ":", " : "]) + expr(rng, d - 1, custom) for _ in range(rng.randint(1, 3))]
    return "{" + ", ".join(pairs) + "}"


def expr(rng, d, custom=False):
    if d <= 0:
        return leaf(rng)
    r = rng.random()
    if r < 0.12:
        return leaf(rng)
    if r < 0.42:
        base = expr(rng, d - 1, custom) if rng.random() < 0.6 else ident(rng)
        for _ in range(rng.choice([1, 1, 2, 3])):
            base = postfix(rng, base, d - 1, custom)
        return base
    if r < 0.55:
        return call(rng, d, custom)
    if r < 0.67:
        parts = [expr(rng, d - 1, custom) for _ in range(rng.randint(2, 3))]
        out = parts[0]
        for p in parts[1:]:
            op = rng.choice(BINOPS)
            out += (" " + op + " " if rng.random() < 0.7 else op) + p
        return out
    if r < 0.72:
        return "!" + expr(rng, d - 1, custom)
    if r < 0.77:
        return "(" + expr(rng, d - 1, custom) + ")"
    if r < 0.83:
        return "[" + ", ".join(expr(rng, d - 1, custom) for _ in range(rng.randint(1, 3))) + "]"
    if r < 0.88:
        return multi_hash(rng, d, custom)
    if r < 0.92:
        return "&" + expr(rng, d - 1, custom)
    if r < 0.96:
        return rng.choice(["[?" + cond(rng, d - 1, custom) + "]", "*." + ident(rng), "[*]." + ident(rng), "[]." + ident(rng), "@." + ident(rng)])
    return rng.choice(["foo[?bar > baz][?qux > baz]", "a.b.c.d.e.f.g", "sort(@)[:3]", "sort(@)[-3:]", "a[*].b[*].c[*]", "a || b && c",
                       "a && b || c", "!a.b", "a.b | [0]", "a < b == c", "a == b < c", "&a | b", "*.*.*", "[][]", "a[0][1][2]",
                       "a[*][0]", "a[:2][0]", "a[0][:2]", "@.@", "@[0]", "a.[b][0]", "length(@) > `2`", '"f"(@)', "'a'()", "@()",
                       "a.b()", "[0](a)", "a.*.b[]", "a[?b]|[0]", "{a: b}.a", "[a, b][]", "a[1:2:3:4]", "a[::0]", "a = b", "a=",
                       "a !=b", "a ! b", "a | | b", "&&a", "a.'b'", "a.`1`", "a.[*]", "a.@", "foo.-1", "a[?a==`1`]", "a[? b < 'x']", "`1` == `true`", "`0` != `false`", "`true` == `1`", "[?x == `true`]", "`[1]` == `[true]`"])


def mutate(rng, text):
    r = rng.random()
    if r < 0.05:
        return rng.choice(["", " ", "\t", "\n ", "  a  ", "@", ".", "[", "]", "|", "``", "''", '""', "&", "!", "-", "=", "?", "a.", ".a"])
    if r < 0.12:  # deep nesting, kept below the original's recursion limit
        n = rng.randint(10, 110)
        form = rng.random()
        if form < 0.25:
            return "(" * n + text + ")" * n
        if form < 0.45:
            return "[" * n + rng.choice(KEYS) + "]" * n
        if form < 0.6:
            return ".".join(rng.choice(KEYS) for _ in range(n * 2))
        if form < 0.7:
            return "!" * n + text
        if form < 0.8:
            return rng.choice(KEYS) + "[0]" * n
        if form < 0.9:
            return "{a: " * n + "b" + "}" * n
        return "|".join(rng.choice(KEYS) for _ in range(n))
    out = text
    for _ in range(rng.choice([1, 1, 1, 2, 3])):
        if not out:
            out = rng.choice(JUNK)
            continue
        i = rng.randrange(len(out))
        kind = rng.random()
        if kind < 0.3:
            out = out[:i] + out[i + 1:]
        elif kind < 0.5:
            out = out[:i] + out[i] + out[i:]
        elif kind < 0.75:
            out = out[:i] + rng.choice(JUNK + chr(0x4E2D) + chr(0x1F600) + chr(0)) + out[i:]
        elif kind < 0.85 and i + 1 < len(out):
            out = out[:i] + out[i + 1] + out[i] + out[i + 2:]
        elif kind < 0.93:
            out = out[:i]
        else:
            out = out[:i] + rng.choice(["]", ")", "}", "[", "(", "{", "[?", "`", "'", '"', "&&", "||"]) + out[i:]
    return out


def gen_expr_text(rng, custom=False):
    text = expr(rng, rng.choice([1, 2, 2, 3, 3, 4]), custom)
    if rng.random() < 0.25:
        text = mutate(rng, text)
    return text


def gen_args(rng, name):
    kinds = FUNCS.get(name, ["any"])
    args = []
    for kind in kinds:
        reps = rng.choice([0, 1, 2]) if kind.startswith("*") else 1
        for _ in range(reps):
            k = kind.lstrip("*")
            if rng.random() < 0.25:
                args.append(gen_value(rng, 2))
            elif k in ("num", "str", "arr_num", "arr_str"):
                args.append(typed(rng, k))
            elif k == "arr_ns":
                args.append(typed(rng, rng.choice(["arr_num", "arr_str"])))
            elif k in ("obj",):
                args.append(gen_value(rng, 2) if rng.random() < 0.3 else {rng.choice(KEYS): scalar(rng) for _ in range(rng.randint(0, 3))})
            elif k == "arr_or_str":
                args.append(rng.choice([typed(rng, "arr_num"), typed(rng, "arr_str"), rng.choice(STRINGS), [scalar(rng) for _ in range(3)]]))
            else:
                args.append(gen_value(rng, 2))
    if rng.random() < 0.1:
        if args and rng.random() < 0.5:
            args.pop()
        else:
            args.append(scalar(rng))
    return args


def gen(rng):
    r = rng.random()
    if r < 0.004:
        return ["constants"]
    if r < 0.012:
        return ["exc", rng.randint(0, 40), rng.choice(["f", "sort_by", "", chr(0xE9)]), rng.choice(["foo.bar", "", "a" * 30, chr(0x4E2D) + "x"])]
    if r < 0.02:
        return ["ast", rng.randint(0, 3), json.dumps(gen_value(rng, 2))]
    if r < 0.03:
        return ["graphviz", gen_expr_text(rng), gen_expr_text(rng)]
    if r < 0.04:
        n = rng.choice([3, 511, 512, 513, 514, 515, 700])
        return ["cache", n, rng.random() < 0.5, rng.choice(["class", "instance", "none"]), rng.randint(0, 9)]
    if r < 0.16:
        name = rng.choice(list(FUNCS) + ["bogus"])
        return ["call", name, json.dumps(gen_args(rng, name))]
    custom = rng.random() < 0.12
    text = gen_expr_text(rng, custom)
    docs = [json.dumps(gen_doc(rng)) for _ in range(rng.choice([1, 1, 1, 2]))]
    if custom:
        names = sorted(rng.sample(list(CUSTOM), rng.randint(1, len(CUSTOM))))
        mode = ["custom", names, rng.random() < 0.3]
    else:
        mode = rng.choice(["none", "none", "default", "ordered", "ordered_input", "both"])
    return ["expr", text, docs, mode, rng.random() < 0.15]


# ---------------------------------------------------------------- recording

def scrub(text):
    return ADDRESS.sub(r"<\1 object>", text)


def val(x):
    """A type-tagged, JSON-friendly form that never depends on object addresses."""
    name = type(x).__name__
    if x is None or isinstance(x, (bool, int, float)):
        return [name, repr(x)]
    if isinstance(x, str):
        return [name, scrub(x)]
    if isinstance(x, dict):
        return [name, [[val(k), val(v)] for k, v in x.items()]]
    if isinstance(x, (list, tuple)):
        return [name, [val(v) for v in x]]
    if name == "_Expression":
        try:
            return [name, scrub(repr(x.expression))]
        except Exception as exc:
            return [name, ["exc", type(exc).__name__]]
    return [name, "?"]


def cap(obj, limit=1500):
    text = json.dumps(obj, separators=(",", ":"))
    if len(text) <= limit:
        return obj
    return ["capped", len(text), text[:160], hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:20]]


EXC_ATTRS = ["expression", "lex_position", "token_value", "token_type", "msg", "lexer_position", "lexer_value", "message",
             "expected_arity", "actual_arity", "function_name", "current_value", "actual_type", "expected_types"]


def exc_rec(exc):
    cls = type(exc)
    rec = ["exc", cls.__name__, ",".join(c.__name__ for c in cls.__mro__)]
    if any(c.__name__ == "JMESPathError" for c in cls.__mro__):
        try:
            rec.append(scrub(str(exc)))
        except Exception as inner:
            rec.append(["str-exc", type(inner).__name__])
        attrs = []
        for attr in EXC_ATTRS:  # values in the order of EXC_ATTRS
            try:
                attrs.append(val(getattr(exc, attr)))
            except AttributeError:
                attrs.append("missing")
        rec.append(attrs)
        rec.append(val(exc.args))
    return rec


def attempt(fn):
    try:
        return ["ok", cap(val(fn()))]
    except Exception as exc:
        return exc_rec(exc)


def with_warnings(fn):
    """Call fn and return (record, warnings, value). value is None when fn raised."""
    box = []
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            box.append(fn())
            rec = ["ok"]
        except Exception as exc:
            rec = exc_rec(exc)
    return rec, [[w.category.__name__, str(w.message)] for w in caught], (box[0] if box else None)


def tokens_rec(lexer_mod, text):
    """One string per token: type|start|end, then |value unless the value is the str text[start:end]."""
    out = []
    gen_tokens = lexer_mod.Lexer().tokenize(text)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            for tok in gen_tokens:
                start, end, value = tok["start"], tok["end"], tok["value"]
                item = "%s|%r|%r" % (tok["type"], start, end)
                if not (type(value) is str and type(start) is int and type(end) is int and value == text[start:end]):
                    item += "|" + json.dumps(val(value))
                if list(tok) != ["type", "value", "start", "end"]:
                    item += "|keys=" + ",".join(map(str, tok))
                out.append(item)
        except Exception as exc:
            out.append(exc_rec(exc))
    return [cap(out, 2500), [[w.category.__name__, str(w.message)] for w in caught]]


def load_doc(text, ordered):
    return json.loads(text, object_pairs_hook=OrderedDict) if ordered else json.loads(text)


# ---------------------------------------------------------------- custom functions

def body(kind):
    if kind == "add":
        return lambda self, x, y: x + y
    if kind == "length0":
        return lambda self, s: 0 if s is None else len(s)
    if kind == "first":
        return lambda self, arr: arr[0] if arr else None
    if kind == "concat":
        return lambda self, *parts: "".join(parts)
    if kind == "upper":
        return lambda self, s: s.upper()
    if kind == "kind":
        return lambda self, x: type(x).__name__
    if kind == "twice":
        return lambda self, ref, arr: [ref.visit(ref.expression, ref.visit(ref.expression, e)) for e in arr]
    return lambda self, arr, i: arr[int(i) % len(arr)] if arr else None


def custom_class(functions, names, nested):
    attrs = {}
    for name in names:
        sig, kind = CUSTOM[name]
        fn = body(kind)
        attrs["_func_" + name] = functions.signature(*sig)(fn) if sig is not None else fn
    attrs["helper"] = functions.signature({"types": []})(lambda self, x: x)  # no _func_ prefix: not a function
    base = functions.Functions
    if nested:
        base = types.new_class("Middle", (base,), {}, lambda ns: ns.update({"_func_mid": functions.signature({"types": ["number"]})(lambda self, x: -x)}))
    return types.new_class("CustomFunctions", (base,), {}, lambda ns: ns.update(attrs))


# ---------------------------------------------------------------- runners

def run_expr(jmespath, case):
    from jmespath import functions, lexer, parser, visitor
    _, text, docs, mode, extras = case
    out = [tokens_rec(lexer, text)]
    rec, warns, parsed = with_warnings(lambda: jmespath.compile(text))
    out.append([rec, warns])
    if parsed is None:
        rec2, warns2, _ = with_warnings(lambda: jmespath.search(text, None))
        out.append(rec2[:2] + [rec2 == rec, warns2])
        return out
    out.append([type(parsed).__name__, parsed.expression == text, cap(scrub(repr(parsed.parsed)), 1200), repr(parsed) == repr(parsed.parsed)])
    out.append([jmespath.compile(text) is parsed, parser.Parser().parse(text) is parsed])
    options, ordered_input = None, False
    if mode == "default":
        options = visitor.Options()
    elif mode == "ordered":
        options = visitor.Options(dict_cls=OrderedDict)
    elif mode == "ordered_input":
        ordered_input = True
    elif mode == "both":
        options, ordered_input = jmespath.Options(dict_cls=OrderedDict), True
    elif isinstance(mode, list):
        cls = custom_class(functions, mode[1], mode[2])
        options = jmespath.Options(dict_cls=OrderedDict if mode[2] else None, custom_functions=cls())
        out.append(sorted(cls.FUNCTION_TABLE))
    for doc in docs:
        data = load_doc(doc, ordered_input)
        got = attempt(lambda: parsed.search(data, options=options) if options is not None or mode != "none" else parsed.search(data))
        out.append(got)
    data = load_doc(docs[0], ordered_input)
    again = attempt(lambda: jmespath.search(text, data, options) if options is not None else jmespath.search(text, data))
    out.append(again == out[-len(docs)] or again)
    if extras:
        out.append(attempt(parsed._render_dot_file))
        out.append(attempt(lambda: visitor.TreeInterpreter(options).visit(parsed.parsed, load_doc(docs[-1], ordered_input))))
    return out


def run_call(case):
    from jmespath import functions
    _, name, args = case
    fns = functions.Functions()
    return [attempt(lambda: fns.call_function(name, json.loads(args)))]


def run_cache(jmespath, case):
    from jmespath import parser
    _, n, reverse, how, salt = case
    if how == "class":
        parser.Parser.purge()
    elif how == "instance":
        parser.Parser().purge()
    texts = ["k%d_%d.v" % (salt, i) for i in range(n)]
    first = [parser.Parser().parse(t) for t in texts]
    order = list(range(n))[::-1] if reverse else list(range(n))
    bits = "".join("1" if jmespath.compile(texts[i]) is first[i] else "0" for i in order)
    out = [n, parser.Parser._MAX_SIZE, bits]
    probe = jmespath.compile(texts[order[-1]])
    parser.Parser.purge()
    out.append([jmespath.compile(texts[order[-1]]) is probe, jmespath.compile(texts[order[-1]]) is jmespath.compile(texts[order[-1]])])
    return out


def run_custom(jmespath, case):
    return run_expr(jmespath, case)


def run_exc(case):
    from jmespath import exceptions as E
    _, pos, name, expression = case
    made = []

    def build(fn):
        try:
            made.append(exc_rec(fn()))
        except Exception as exc:
            made.append(["build-exc", type(exc).__name__])

    build(lambda: E.ParseError(pos, "tok", "unquoted_identifier"))
    build(lambda: E.ParseError(pos, 5, "number", "Custom message"))
    build(lambda: E.IncompleteExpressionError(pos, "", "eof"))
    build(lambda: E.LexerError(lexer_position=pos, lexer_value="=", message="Unknown token '='"))
    build(lambda: E.LexerError(pos, "x", "Bad", expression=expression))
    build(lambda: E.ArityError(1, pos, name))
    build(lambda: E.ArityError(pos, 1, name))
    build(lambda: E.VariadictArityError(1, 0, name))
    build(lambda: E.VariadictArityError(pos, 0, name))
    build(lambda: E.JMESPathTypeError(name, [1, "a", None, True, {"k": 1.5}], "array", ["string", "number"]))
    build(lambda: E.JMESPathTypeError(name, expression, "string", ["number"]))
    build(lambda: E.EmptyExpressionError())
    build(lambda: E.UnknownFunctionError("Unknown function: %s()" % name))
    build(lambda: E.JMESPathError(name, pos))
    for i in (0, 2):
        try:
            err = E.IncompleteExpressionError(pos, "x", "eof") if i == 0 else E.ParseError(pos, "x", "lbracket")
            err.expression = expression if i else None
            if i == 0:
                err.set_expression(expression)
            made.append(exc_rec(err))
        except Exception as exc:
            made.append(["build-exc", type(exc).__name__])
    return made


def run_ast(case):
    from jmespath import ast, visitor
    _, variant, doc = case
    data = json.loads(doc)
    f = ast.field
    nodes = [
        ast.comparator("eq", f("a"), ast.literal(1)), ast.current_node(), ast.expref(f("a")), ast.function_expression("length", [f("a")]),
        f("a"), ast.filter_projection(f("a"), f("b"), ast.comparator("gt", f("c"), ast.literal(variant))), ast.flatten(f("a")),
        ast.identity(), ast.index(variant - 2), ast.index_expression([f("a"), ast.index(0)]), ast.key_val_pair("k", f("a")),
        ast.literal([1, 2]), ast.multi_select_dict([ast.key_val_pair("x", f("a"))]), ast.multi_select_list([f("a"), f("b")]),
        ast.or_expression(f("a"), f("b")), ast.and_expression(f("a"), f("b")), ast.not_expression(f("a")), ast.pipe(f("a"), f("b")),
        ast.projection(f("a"), f("b")), ast.subexpression([f("a"), f("b")]), ast.slice(None, variant, -1 if variant else None),
        ast.value_projection(f("a"), f("b")), {"type": "bogus", "children": []}, ast.comparator("like", f("a"), f("b")),
        ast.slice(0, None, 0),
    ]
    out = [repr(node) for node in nodes]
    interp = visitor.TreeInterpreter()
    for node in nodes:
        out.append(attempt(lambda: interp.visit(node, data)))
    out.append(attempt(lambda: visitor.Visitor().visit(f("a"))))
    return out


def run_graphviz(jmespath, case):
    from jmespath import visitor
    _, first, second = case
    out = []
    viz = visitor.GraphvizVisitor()
    for text in (first, second):
        rec, _, parsed = with_warnings(lambda: jmespath.compile(text))
        if parsed is None:
            out.append(rec[:2])
            continue
        out.append(cap(attempt(lambda: viz.visit(parsed.parsed)), 4000))
    return out


def run_constants(jmespath):
    from jmespath import exceptions, functions, lexer, parser, visitor
    out = [jmespath.__version__, [hasattr(jmespath, n) for n in ("search", "compile", "Options", "parser")]]
    out.append(sorted(parser.Parser.BINDING_POWER.items()))
    out.append([parser.Parser._MAX_SIZE, parser.Parser._PROJECTION_STOP])
    out.append(sorted(lexer.Lexer.SIMPLE_TOKENS.items()))
    out.append([sorted(getattr(lexer.Lexer, n)) for n in ("START_IDENTIFIER", "VALID_IDENTIFIER", "VALID_NUMBER", "WHITESPACE")])
    out.append(list(functions.TYPES_MAP.items()))
    out.append([[k, list(v)] for k, v in functions.REVERSE_TYPES_MAP.items()])
    out.append([[name, json.dumps(spec["signature"], sort_keys=True)] for name, spec in sorted(functions.Functions.FUNCTION_TABLE.items())])
    out.append([sorted(visitor.TreeInterpreter.COMPARATOR_FUNC), visitor.TreeInterpreter.MAP_TYPE.__name__, visitor.TreeInterpreter._EQUALITY_OPS])
    opts = jmespath.Options()
    out.append([opts.dict_cls, opts.custom_functions, jmespath.Options is visitor.Options])
    names = ["JMESPathError", "ParseError", "IncompleteExpressionError", "LexerError", "ArityError", "VariadictArityError",
             "JMESPathTypeError", "EmptyExpressionError", "UnknownFunctionError"]
    out.append([[n, [c.__name__ for c in getattr(exceptions, n).__mro__]] for n in names])
    return out


def run(case):
    import jmespath

    kind = case[0]
    if kind == "expr":
        out = run_expr(jmespath, case)
    elif kind == "call":
        out = run_call(case)
    elif kind == "cache":
        out = run_cache(jmespath, case)
    elif kind == "exc":
        out = run_exc(case)
    elif kind == "ast":
        out = run_ast(case)
    elif kind == "graphviz":
        out = run_graphviz(jmespath, case)
    else:
        out = run_constants(jmespath)
    return json.dumps(out, separators=(",", ":"))
