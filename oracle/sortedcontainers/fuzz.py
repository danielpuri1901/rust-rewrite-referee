"""Differential fuzz for sortedcontainers 2.4.0.

gen(rng) builds one JSON-friendly case without touching the library: a
program that builds one container and runs a random sequence of operations
on it. run(case) executes the program against whatever `sortedcontainers`
is installed and returns one compact JSON string per step: the return value
(type-tagged) or the exception class name. Checkpoint steps record the full
contents, len, repr, the result of _check() and the internal layout
(_load and the length of every sublist in _lists), because the upstream
tests read and write _lists, _maxes, _keys, _index and _len, so that state
is part of what a port must keep.

Element values are written as specs: an int or str stands for itself;
["f", text] is float(text); ["b", flag] a bool; ["t", [...]] a tuple;
["l", [...]] a list (unhashable); ["n"] None. Key functions come from a
fixed table of builtins and operator objects, so they pickle and their
repr is stable. Hash-based containers only hold values whose hash does not
depend on PYTHONHASHSEED where iteration order could leak into results.
Unusual characters are built with chr().

The "huge" kind (about 12% of cases) builds a container of range(n) and runs
get and delete with slices and integer indexes, islice and pop, whose start,
stop or step lie near the machine limits (2**63 - 1, 2**63, 2**64 and their
negatives), on SortedList, SortedKeyList, SortedSet, SortedDict and the
SortedDict keys, values and items views.
"""
import contextlib
import copy
import hashlib
import io
import json
import operator
import pickle
import re

KEY_NAMES = ["neg", "abs", "mod7", "floordiv3", "str", "repr", "len", "lower", "item0"]
KEYS_FOR = {
    "int": ["neg", "abs", "mod7", "floordiv3", "str", "repr"],
    "num": ["neg", "abs", "str", "repr", "floordiv3"],
    "nan": ["neg", "abs", "str"],
    "str": ["len", "lower", "str", "repr"],
    "tuple": ["len", "item0", "str", "repr"],
    "list": ["len", "item0", "str"],
    "mixed": ["str", "repr", "neg"],
    "smixed": ["str", "repr", "neg", "abs"],
}
WORD_CHARS = ["a", "b", "A", "B", "z", "0", " ", chr(0xE9), chr(0x1F600), chr(0x130), "~"]
LOADS = [4, 4, 5, 6, 7, 8, 10, 13, 17, 1000]
FLOATS = ["0.5", "-0.5", "1.0", "-0.0", "0.0", "2.5", "-3.25", "1e300", "7.0"]
INC = [[True, True], [True, False], [False, True], [False, False]]
STEPS = [None, None, 1, 1, 2, 3, -1, -1, -2, -3]
CMP_OPS = ["eq", "ne", "lt", "le", "gt", "ge"]


# ---------------------------------------------------------------- generators

def elem(rng, dom):
    r = rng.random()
    if dom == "int":
        if r < 0.92:
            return rng.randint(-15, 15)
        return rng.choice([10 ** 20, -10 ** 20, 2 ** 63, -2 ** 63 - 1, 10 ** 6])
    if dom in ("num", "nan"):
        if dom == "nan" and r < 0.08:
            return ["f", "nan"]
        if r < 0.5:
            return rng.randint(-6, 6)
        if r < 0.82:
            return ["f", rng.choice(FLOATS)]
        if r < 0.92:
            return ["f", rng.choice(["inf", "-inf"])]
        return ["b", rng.random() < 0.5]
    if dom == "str":
        return "".join(rng.choice(WORD_CHARS) for _ in range(rng.choice([0, 1, 1, 2, 2, 3])))
    if dom == "tuple":
        return ["t", [rng.randint(-3, 3) for _ in range(rng.choice([0, 1, 1, 2, 2, 2, 3, 3, 3, 3]))]]
    if dom == "list":
        return ["l", [rng.randint(-3, 3) for _ in range(rng.choice([0, 1, 2, 2, 3]))]]
    if r < 0.88:  # mixed: mostly ints, sometimes a value that cannot be compared with them
        return rng.randint(-10, 10)
    if dom == "smixed":  # for sets: every hash here is independent of PYTHONHASHSEED
        return rng.choice([["t", [1]], ["f", "1.5"], ["l", [2]], ["t", []]])
    return rng.choice(["a", ["t", [1]], ["n"], ["f", "1.5"], ["l", [2]]])


def elems(rng, dom, n):
    return [elem(rng, dom) for _ in range(n)]


def size(rng):
    r = rng.random()
    if r < 0.25:
        return rng.randint(0, 6)
    if r < 0.8:
        return rng.randint(7, 60)
    return rng.randint(61, 260)


def kval(rng, keyname, dom):
    """A value in the key space of `keyname`, for bisect_key_* and irange_key."""
    if keyname in ("str", "repr", "lower"):
        return rng.choice(["", "-1", "0", "1", "5", "a", "b", "(1", "[", "'a", "A", "z", "-"])
    if keyname == "identity":
        return elem(rng, dom)
    if keyname in ("neg", "abs", "mod7", "floordiv3", "len", "item0"):
        return rng.randint(-15, 15) if keyname not in ("mod7", "len") else rng.randint(-1, 7)
    return rng.randint(-5, 5)


def index_arg(rng, n):
    r = rng.random()
    if r < 0.8:
        return rng.randint(-n - 1, n) if n else rng.randint(-2, 2)
    return rng.choice([0, -1, n, -n - 1, n + 5, -n - 5, 2 ** 40])


def slice_arg(rng, n):
    def end():
        return None if rng.random() < 0.3 else rng.randint(-n - 3, n + 3)
    return ["s", end(), end(), rng.choice(STEPS) if rng.random() < 0.97 else 0]


def bound_args(rng, n):
    """Arguments for index(value, start, stop) or islice(start, stop)."""
    r = rng.random()
    if r < 0.3:
        return []
    if r < 0.55:
        return [rng.randint(-n - 2, n + 2)]
    return [rng.choice([None, rng.randint(-n - 2, n + 2)]), rng.choice([None, rng.randint(-n - 2, n + 2)])]


def irange_args(rng, make):
    lo = None if rng.random() < 0.25 else make()
    hi = None if rng.random() < 0.25 else make()
    inc = rng.choice(INC) if rng.random() < 0.7 else None
    return [lo, hi, inc, rng.random() < 0.3]


def seq_other(rng, dom, n):
    kind = rng.choice(["list", "tuple", "SL", "int", "self", "self", "selfplus", "selfdrop", "selfswap", "str"])
    if kind == "int":
        return ["int", rng.randint(-3, 3)]
    if kind == "str":
        return ["str", "abc"]
    if kind.startswith("self"):
        return [kind, elem(rng, dom)]
    return [kind, elems(rng, dom, rng.randint(0, 6))]


def gen_list_op(rng, dom, keyname, n):
    keyed = keyname is not None
    r = rng.random()
    v = lambda: elem(rng, dom)
    if r < 0.14:
        return ["add", v()]
    if r < 0.19:
        big = rng.random() < 0.25
        return ["update", elems(rng, dom, rng.randint(n // 4, n + 30) if big else rng.randint(0, 6))]
    if r < 0.24:
        return [rng.choice(["discard", "remove"]), v()]
    if r < 0.29:
        return ["pop"] if rng.random() < 0.3 else ["pop", index_arg(rng, n)]
    if r < 0.36:
        return ["get", index_arg(rng, n)]
    if r < 0.41:
        return ["get", slice_arg(rng, n)]
    if r < 0.44:
        return ["del", index_arg(rng, n)]
    if r < 0.47:
        return ["del", slice_arg(rng, n)]
    if r < 0.51:
        return [rng.choice(["contains", "count"]), v()]
    if r < 0.55:
        return ["index", v()] + bound_args(rng, n)
    if r < 0.61:
        return [rng.choice(["bisect_left", "bisect_right", "bisect"]), v()]
    if r < 0.645:
        return [rng.choice(["bisect_key_left", "bisect_key_right", "bisect_key"]), kval(rng, keyname or "identity", dom)]
    if r < 0.69:
        return ["irange"] + irange_args(rng, v)
    if r < 0.71:
        return ["irange_key"] + irange_args(rng, lambda: kval(rng, keyname or "identity", dom))
    if r < 0.74:
        return ["islice", bound_args(rng, n), rng.choice([None, True, False])]
    if r < 0.76:
        return [rng.choice(["iter", "reversed", "len", "key", "copy", "copy.copy", "deepcopy", "pickle", "repr", "clear" if rng.random() < 0.3 else "len"])]
    if r < 0.79:
        return [rng.choice(["plus", "rplus", "iadd"]), elems(rng, dom, rng.randint(0, 8))]
    if r < 0.81:
        return [rng.choice(["mul", "rmul", "imul"]), rng.choice([-1, 0, 1, 2, 2, 3])]
    if r < 0.87:
        return ["cmp", rng.choice(CMP_OPS), seq_other(rng, dom, n)]
    if r < 0.885:
        return ["notimpl", rng.choice(["setitem", "append", "extend", "insert", "reverse", "setslice"]), v()]
    if r < 0.89:
        return ["corrupt", rng.randint(0, 50)]
    if r < 0.92:
        return ["reset", rng.choice(LOADS)]
    return ["check"]


def iterable_arg(rng, dom, hashable=True):
    kind = rng.choice(["list", "set", "SS", "tuple", "frozenset"] if hashable else ["list", "tuple"])
    n = rng.randint(0, 6) if rng.random() < 0.8 else rng.randint(10, 60)
    return [kind, elems(rng, dom, n)]


def gen_set_op(rng, dom, keyname, n):
    r = rng.random()
    v = lambda: elem(rng, dom)
    if r < 0.12:
        return ["add", v()]
    if r < 0.18:
        return [rng.choice(["discard", "remove"]), v()]
    if r < 0.22:
        return ["pop"] if rng.random() < 0.3 else ["pop", index_arg(rng, n)]
    if r < 0.27:
        return ["get", index_arg(rng, n) if rng.random() < 0.6 else slice_arg(rng, n)]
    if r < 0.31:
        return ["del", index_arg(rng, n) if rng.random() < 0.6 else slice_arg(rng, n)]
    if r < 0.35:
        return [rng.choice(["contains", "count"]), v()]
    if r < 0.38:
        return ["index", v()] + bound_args(rng, n)
    if r < 0.42:
        return [rng.choice(["bisect_left", "bisect_right", "bisect"]), v()]
    if r < 0.44:
        return [rng.choice(["bisect_key_left", "bisect_key_right", "bisect_key"]), kval(rng, keyname or "identity", dom)]
    if r < 0.47:
        return ["irange"] + irange_args(rng, v)
    if r < 0.48:
        return ["irange_key"] + irange_args(rng, lambda: kval(rng, keyname or "identity", dom))
    if r < 0.50:
        return ["islice", bound_args(rng, n), rng.choice([None, True, False])]
    if r < 0.62:
        name = rng.choice(["difference", "difference_update", "intersection", "intersection_update", "union", "update"])
        return [name] + [iterable_arg(rng, dom) for _ in range(rng.choice([0, 1, 1, 1, 2]))]
    if r < 0.66:
        return [rng.choice(["symmetric_difference", "symmetric_difference_update", "isdisjoint", "issubset", "issuperset"]), iterable_arg(rng, dom)]
    if r < 0.74:
        return ["binop", rng.choice(["-", "&", "^", "|"]), rng.random() < 0.35, iterable_arg(rng, dom)]
    if r < 0.79:
        return ["ibinop", rng.choice(["-", "&", "^", "|"]), iterable_arg(rng, dom)]
    if r < 0.85:
        return ["cmp", rng.choice(CMP_OPS), rng.choice([iterable_arg(rng, dom), ["self", None], ["selfplus", v()], ["selfdrop", None]])]
    if r < 0.88:
        return [rng.choice(["iter", "reversed", "len", "key", "copy", "copy.copy", "deepcopy", "pickle", "repr", "clear" if rng.random() < 0.3 else "len"])]
    if r < 0.91:
        return ["reset", rng.choice(LOADS)]
    return ["check"]


def dval(rng):
    r = rng.random()
    if r < 0.55:
        return rng.randint(-5, 5)
    if r < 0.8:
        return rng.choice(["x", "y", "", chr(0xE9)])
    if r < 0.92:
        return ["n"]
    return ["l", [rng.randint(0, 2)]]  # unhashable value: items() set operations raise


def pairs(rng, dom, n):
    return [[elem(rng, dom), dval(rng)] for _ in range(n)]


def view_op(rng, which, dom, n):
    key = lambda: elem(rng, dom)
    item = lambda: ["t", [key(), dval(rng)]]
    if which == "values":
        names = ["len", "contains", "get", "gets", "del", "dels", "index", "count", "reversed", "list", "repr"]
    else:
        names = ["len", "contains", "get", "gets", "del", "dels", "index", "count", "reversed", "list", "repr", "&", "|", "-", "^", "r-", "eq", "le", "lt", "ge", "isdisjoint"]
    name = rng.choice(names)
    one = {"keys": key, "items": item, "values": lambda: dval(rng)}[which]
    if name in ("contains", "index", "count"):
        return [name, one()]
    if name in ("get", "del"):
        return [name, index_arg(rng, n)]
    if name in ("gets", "dels"):
        return [name, slice_arg(rng, n)]
    if name in ("&", "|", "-", "^", "r-", "eq", "le", "lt", "ge", "isdisjoint"):
        return [name, [one() for _ in range(rng.randint(0, 5))]]
    return [name]


def gen_dict_op(rng, dom, keyname, n):
    r = rng.random()
    k = lambda: elem(rng, dom)
    if r < 0.14:
        return ["set", k(), dval(rng)]
    if r < 0.19:
        return [rng.choice(["getk", "delk", "in"]), k()]
    if r < 0.22:
        return ["dget", k()] + ([dval(rng)] if rng.random() < 0.5 else [])
    if r < 0.27:
        return ["pop", k()] + ([dval(rng)] if rng.random() < 0.5 else [])
    if r < 0.31:
        return [rng.choice(["popitem", "peekitem"])] + ([index_arg(rng, n)] if rng.random() < 0.7 else [])
    if r < 0.34:
        return ["setdefault", k()] + ([dval(rng)] if rng.random() < 0.6 else [])
    if r < 0.40:
        mode = rng.choice(["dict", "pairs", "kw", "both", "sd"])
        m = rng.randint(0, 5) if rng.random() < 0.7 else rng.randint(n // 8 + 1, n + 20)
        kw = {rng.choice(["a", "b", "zz"]): dval(rng) for _ in range(rng.randint(1, 2))}
        return ["update", mode, pairs(rng, dom, m), kw]
    if r < 0.44:
        return [rng.choice(["or", "ror", "ior"]), rng.choice(["dict", "sd", "list"]), pairs(rng, dom, rng.randint(0, 6))]
    if r < 0.47:
        return ["fromkeys", elems(rng, dom, rng.randint(0, 8))] + ([dval(rng)] if rng.random() < 0.5 else [])
    if r < 0.62:
        which = rng.choice(["keys", "keys", "items", "values"])
        return ["view", which, view_op(rng, which, dom, n)]
    if r < 0.65:
        return ["index", k()] + bound_args(rng, n)
    if r < 0.69:
        return [rng.choice(["bisect_left", "bisect_right", "bisect"]), k()]
    if r < 0.71:
        return [rng.choice(["bisect_key_left", "bisect_key_right", "bisect_key"]), kval(rng, keyname or "identity", dom)]
    if r < 0.74:
        return ["irange"] + irange_args(rng, k)
    if r < 0.75:
        return ["irange_key"] + irange_args(rng, lambda: kval(rng, keyname or "identity", dom))
    if r < 0.77:
        return ["islice", bound_args(rng, n), rng.choice([None, True, False])]
    if r < 0.79:
        return ["iloc", index_arg(rng, n) if rng.random() < 0.7 else slice_arg(rng, n)]
    if r < 0.82:
        return ["eq", rng.choice(["dict", "sd", "self", "list"]), pairs(rng, dom, rng.randint(0, 4))]
    if r < 0.86:
        return [rng.choice(["iter", "reversed", "len", "key", "copy", "copy.copy", "deepcopy", "pickle", "repr", "recurse", "clear" if rng.random() < 0.3 else "len"])]
    if r < 0.89:
        return ["reset", rng.choice(LOADS)]
    return ["check"]


SET_DOMS = ["int", "int", "num", "tuple", "smixed", "list"]
DICT_DOMS = ["int", "int", "num", "str", "str", "tuple", "mixed", "list"]
LIST_DOMS = ["int", "int", "int", "num", "nan", "str", "str", "tuple", "list", "mixed"]


def pick_key(rng, dom):
    names = KEYS_FOR[dom]
    return rng.choice(names) if rng.random() < 0.93 else rng.choice(KEY_NAMES)


def gen_container(rng):
    kind = rng.choice(["SL", "SL", "SKL", "SKL", "SS", "SS", "SD", "SD"])
    if kind == "SS":
        dom = rng.choice(SET_DOMS)
    elif kind == "SD":
        dom = rng.choice(DICT_DOMS)
    else:
        dom = rng.choice(LIST_DOMS)
    n = size(rng)
    if kind == "SL":
        how = rng.choice(["plain", "plain", "none", "key"])
        keyname = pick_key(rng, dom) if how == "key" else None
        init = None if how == "none" else elems(rng, dom, n)
        spec = ["SL", how, keyname, init]
    elif kind == "SKL":
        how = rng.choice(["key", "key", "alias", "identity"])
        keyname = "identity" if how == "identity" else pick_key(rng, dom)
        spec = ["SKL", how, keyname, elems(rng, dom, n) if rng.random() < 0.9 else None]
    elif kind == "SS":
        keyname = pick_key(rng, dom) if rng.random() < 0.35 else None
        spec = ["SS", "plain", keyname, elems(rng, dom, n) if rng.random() < 0.9 else None]
    else:
        how = rng.choice(["dict", "pairs", "key", "key", "none_key", "kw", "empty"])
        keyname = pick_key(rng, dom) if how == "key" else None
        spec = ["SD", how, keyname, pairs(rng, dom, n)]
        if how == "kw":
            spec[3] = {rng.choice(["a", "b", "c", "dd", "e"]): dval(rng) for _ in range(rng.randint(0, 4))}
    return kind, dom, keyname, n, spec


def gen(rng):
    """One case: [kind, compact JSON text of the program]. Text keeps the recorded case small."""
    case = gen_case(rng)
    return [case[0], json.dumps(case[1:], separators=(",", ":"))]


HUGE = [2 ** 63 - 1, 2 ** 63 - 2, 2 ** 63, 2 ** 63 + 1, 2 ** 64, 2 ** 64 + 1, 10 ** 30, 2 ** 62,
        -(2 ** 63) + 1, -(2 ** 63), -(2 ** 63) - 1, -(2 ** 64), -(10 ** 30), -(2 ** 62)]
HUGE_KINDS = ["SL", "SKL", "SS", "SD", "SDkeys", "SDvalues", "SDitems"]


def huge_int(rng, n, p):
    if rng.random() < p:
        return rng.choice(HUGE)
    return rng.choice([None, 0, 1, 2, 3, -1, -2, -3, n, n - 1, -n, rng.randint(-n - 2, n + 2)])


def gen_huge(rng):
    kind = rng.choice(HUGE_KINDS)
    n = rng.choice([0, 1, 2, 3, 5, 9, 50, 50, rng.randint(1, 60)])
    ops = []
    for _ in range(rng.randint(3, 8)):
        r = rng.random()
        if r < 0.55:
            if rng.random() < 0.4:  # a start inside the container and a step that slice.indices clamps
                start = rng.choice([1, 2, 3, n // 2, n - 1, -1, -2, -n + 1])
                stop = rng.choice([None, n, n + 1, 2 ** 63 - 1, 2 ** 64, -(2 ** 64)])
                step = rng.choice(HUGE[:8] + HUGE[8:] if rng.random() < 0.2 else HUGE[:8])
            else:
                start, stop = huge_int(rng, n, 0.2), huge_int(rng, n, 0.2)
                q = rng.random()
                step = rng.choice(HUGE[:8]) if q < 0.45 else rng.choice(HUGE[8:]) if q < 0.65 else huge_int(rng, n, 0.0)
            ops.append(["dels" if rng.random() < 0.3 else "gets", ["s", start, stop, step]])
        elif r < 0.75:
            ops.append(["deli" if rng.random() < 0.3 else "geti", rng.choice(HUGE)])
        elif r < 0.9:
            ops.append(["islice", huge_int(rng, n, 0.5), huge_int(rng, n, 0.5), rng.choice([None, True, False])])
        else:
            ops.append(["pop", rng.choice(HUGE)])
    return ["huge", kind, n, rng.choice([None, 4, 5, 17]), ops]


def gen_case(rng):
    r = rng.random()
    if r >= 0.88:  # 12% of all cases: indexes and slices near the machine limits
        return gen_huge(rng)
    r = r / 0.88
    if r < 0.01:
        return ["surface"]
    if r < 0.025:
        return ["recursive", rng.choice(["SL", "SKL", "SD", "SS", "SLlists"])]
    if r < 0.045:
        dom = rng.choice(["int", "num"])
        return ["subclass", rng.choice(["SL", "SKL", "SS", "SD"]), elems(rng, dom, rng.randint(0, 12)), elems(rng, dom, rng.randint(0, 5))]
    kind, dom, keyname, n, spec = gen_container(rng)
    if kind in ("SS", "SD") and dom == "list":
        spec[3] = []  # unhashable values only reach the container through operations
    elif dom in ("mixed", "smixed") and isinstance(spec[3], list):
        spec[3] = [[rng.randint(-10, 10), x[1]] if kind == "SD" else rng.randint(-10, 10) for x in spec[3]]
    ops = []
    if rng.random() < 0.6:
        ops.append(["reset", rng.choice(LOADS[:-1])])
    make_op = {"SL": gen_list_op, "SKL": gen_list_op, "SS": gen_set_op, "SD": gen_dict_op}[kind]
    count = rng.randint(6, 34)
    est = n
    for i in range(count):
        op = make_op(rng, dom, keyname, est)
        ops.append(op)
        name = op[0]
        if name in ("add", "set", "setdefault"):
            est += 1
        elif name in ("pop", "remove", "discard", "del", "popitem", "delk"):
            est = max(est - 1, 0)
        elif name == "update" and kind in ("SL", "SKL"):
            est += len(op[1])
        elif name == "clear":
            est = 0
        if i % 9 == 8:
            ops.append(["check"])
    ops.append(["check"])
    return ["prog", spec, dom, ops]


# ---------------------------------------------------------------- execution

def _keyfuncs():
    return {
        "neg": operator.neg, "abs": abs, "mod7": operator.methodcaller("__mod__", 7), "floordiv3": operator.methodcaller("__floordiv__", 3),
        "str": str, "repr": repr, "len": len, "lower": str.lower, "item0": operator.itemgetter(0),
    }


KEYFUNCS = _keyfuncs()
ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")


def dump(value):
    return json.dumps(value, separators=(",", ":"))


def val(spec):
    if isinstance(spec, list):
        tag = spec[0]
        if tag == "f":
            return float(spec[1])
        if tag == "b":
            return bool(spec[1])
        if tag == "t":
            return tuple(val(x) for x in spec[1])
        if tag == "l":
            return [val(x) for x in spec[1]]
        if tag == "n":
            return None
        if tag == "s":
            return slice(spec[1], spec[2], spec[3])
    return spec


def key_name(func):
    if func is None:
        return None
    for name, known in KEYFUNCS.items():
        if func is known or (name == "item0" and type(func) is operator.itemgetter and repr(func) == "operator.itemgetter(0)") \
                or (name in ("mod7", "floordiv3") and type(func) is operator.methodcaller and repr(func) == repr(known)):
            return name
    return ADDRESS.sub(" at 0x", repr(func))


def short(items):
    """Encoded list, or a digest of it when long."""
    if len(items) <= 16:
        return items
    text = json.dumps(items, sort_keys=True)
    return {"dg": hashlib.sha256(text.encode()).hexdigest()[:16], "n": len(items), "h": items[:2], "t": items[-1:]}


def short_text(text):
    text = ADDRESS.sub(" at 0x", text)
    if len(text) <= 120:
        return text
    return {"tdg": hashlib.sha256(text.encode()).hexdigest()[:16], "n": len(text), "h": text[:30]}


def layout(lst):
    try:
        sizes = [len(x) for x in lst._lists]
        out = [lst._load, lst._len, len(lst._maxes), len(lst._index), lst._offset]
        if len(sizes) <= 16:
            out.append(sizes)
        else:
            out.append({"n": len(sizes), "digest": hashlib.sha256(json.dumps(sizes).encode()).hexdigest()[:16]})
        return out
    except Exception as exc:
        return ["!" + type(exc).__name__]


def enc(value, depth=0):
    """Type-tagged JSON form. Library containers get their contents, key and layout."""
    if depth > 6:
        return {"deep": type(value).__name__}
    t = type(value)
    if value is None or t in (bool, int, float, str):
        if t is float and (value != value or value in (float("inf"), float("-inf"))):
            return {"f": repr(value)}
        return value
    if t is list:
        return short([enc(v, depth + 1) for v in value])
    if t is tuple:
        return {"t": short([enc(v, depth + 1) for v in value])}
    if t is dict:
        return {"dict": short([[enc(k, depth + 1), enc(v, depth + 1)] for k, v in value.items()])}
    if t in (set, frozenset):
        return {t.__name__: short(sorted(json.dumps(enc(v, depth + 1)) for v in value))}
    import sortedcontainers as sc
    if isinstance(value, sc.SortedDict):
        items = [[enc(k, depth + 1), enc(dict.__getitem__(value, k), depth + 1)] for k in value._list]
        return {"SD": t.__name__, "k": key_name(value.key), "i": short(items), "o": short([enc(k, depth + 1) for k in dict.keys(value)]), "L": layout(value._list)}
    if isinstance(value, sc.SortedSet):
        return {"SS": t.__name__, "k": key_name(value.key), "v": short([enc(v, depth + 1) for v in value._list]), "n": len(value._set), "L": layout(value._list)}
    if isinstance(value, (sc.SortedList, sc.SortedKeyList)):
        return {"SL": t.__name__, "k": key_name(value.key), "v": short([enc(v, depth + 1) for v in value]), "L": layout(value)}
    if isinstance(value, (sc.SortedKeysView, sc.SortedItemsView, sc.SortedValuesView)):
        return {"V": t.__name__, "v": short([enc(v, depth + 1) for v in value])}
    if t.__name__ in ("method", "builtin_function_or_method", "function"):
        return {"callable": getattr(value, "__name__", "?")}
    if value is NotImplemented:
        return {"NotImplemented": True}
    try:
        if iter(value) is value:  # an iterator: record that it is one, and what it yields
            return {"it": short([enc(v, depth + 1) for v in value])}
    except TypeError:
        pass
    return {"other": t.__name__, "repr": short_text(repr(value))}


def make_container(sc, spec):
    kind, how, keyname, init = spec
    key = KEYFUNCS.get(keyname)
    if kind == "SL":
        if how == "none":
            return sc.SortedList()
        if how == "key":
            return sc.SortedList([val(x) for x in init], key=key)
        return sc.SortedList([val(x) for x in init])
    if kind == "SKL":
        items = None if init is None else [val(x) for x in init]
        if how == "identity":
            return sc.SortedKeyList(items) if items is not None else sc.SortedKeyList()
        if how == "alias":
            return sc.SortedListWithKey(items, key=key)
        return sc.SortedKeyList(items, key=key)
    if kind == "SS":
        items = None if init is None else [val(x) for x in init]
        return sc.SortedSet(items, key=key) if key is not None else sc.SortedSet(items)
    items = [(val(k), val(v)) for k, v in init] if isinstance(init, list) else {k: val(v) for k, v in init.items()}
    if how == "dict":
        return sc.SortedDict(dict(items))
    if how == "pairs":
        return sc.SortedDict(items)
    if how == "key":
        return sc.SortedDict(key, items)
    if how == "none_key":
        return sc.SortedDict(None, dict(items))
    if how == "kw":
        return sc.SortedDict(**items)
    return sc.SortedDict()


def checked(c):
    """Result of _check() and the diagnostic lines it prints. Traceback frames are left out: their paths differ by arm."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            c._check()
            result = None
        except Exception as exc:
            result = "!" + type(exc).__name__
    lines = buf.getvalue().splitlines()
    kept = [line for line in lines if line and not line.startswith((" ", "Traceback"))]
    if not lines:
        return result
    return [result, bool(lines) and lines[0].startswith("Traceback"), short_text(chr(10).join(kept))]


def snapshot(c, kind):
    out = []
    base = c._list if kind in ("SS", "SD") else c
    for part in ("contents", "len", "repr", "check", "layout"):
        try:
            if part == "contents":
                if kind == "SD":
                    got = [short([[enc(k), enc(dict.__getitem__(c, k))] for k in c._list]), short([enc(k) for k in dict.keys(c)])]
                else:
                    got = short([enc(v) for v in c])
            elif part == "len":
                got = [len(c), len(c._set) if kind == "SS" else None]
            elif part == "repr":
                got = short_text(repr(c))
            elif part == "check":
                got = checked(c)
            else:
                got = layout(base)
            out.append(got)
        except Exception as exc:
            out.append("!" + type(exc).__name__)
    return out


def other_seq(sc, c, spec):
    kind, payload = spec
    if kind == "int":
        return payload
    if kind == "str":
        return payload
    if kind == "list":
        return [val(x) for x in payload]
    if kind == "tuple":
        return tuple(val(x) for x in payload)
    if kind == "SL":
        return sc.SortedList([val(x) for x in payload])
    current = list(c)
    if kind == "self":
        return current
    if kind == "selfplus":
        return current + [val(payload)]
    if kind == "selfdrop":
        return current[:-1]
    if kind == "selfswap":
        if current:
            current[len(current) // 2] = val(payload)
        return current
    return current


def other_iter(sc, spec):
    kind, payload = spec
    items = [val(x) for x in payload]
    if kind == "list":
        return items
    if kind == "tuple":
        return tuple(items)
    if kind == "set":
        return set(items)
    if kind == "frozenset":
        return frozenset(items)
    return sc.SortedSet(items)


CMP = {"eq": operator.eq, "ne": operator.ne, "lt": operator.lt, "le": operator.le, "gt": operator.gt, "ge": operator.ge}
BIN = {"-": operator.sub, "&": operator.and_, "^": operator.xor, "|": operator.or_}
IBIN = {"-": operator.isub, "&": operator.iand, "^": operator.ixor, "|": operator.ior}


def common_op(sc, c, op, kind):
    """Operations shared by every container. Returns (handled, value)."""
    name = op[0]
    if name == "check":
        return True, snapshot(c, kind)
    if name == "corrupt":  # what upstream's stress tests do: drop one sublist, then repair _len and _index by hand
        lst = c._list if kind in ("SS", "SD") else c
        if lst._maxes:
            pos = op[1] % len(lst._maxes)
            del lst._maxes[pos]
            del lst._lists[pos]
            if lst.key is not None:
                del lst._keys[pos]
            lst._len = sum(len(sub) for sub in lst._lists)
            lst._index = []
        return True, checked(c)
    if name == "reset":
        return True, c._reset(op[1])
    if name in ("contains", "in"):
        return True, val(op[1]) in c
    if name == "count":
        return True, c.count(val(op[1]))
    if name == "index":
        return True, c.index(val(op[1]), *[val(x) for x in op[2:]])
    if name in ("bisect_left", "bisect_right", "bisect", "bisect_key_left", "bisect_key_right", "bisect_key"):
        return True, getattr(c, name)(val(op[1]))
    if name in ("irange", "irange_key"):
        lo, hi, inc, rev = op[1:]
        lo, hi = val(lo), val(hi)
        fn = getattr(c, name)
        if inc is None:
            got = fn(lo, hi, reverse=rev) if rev else fn(lo, hi)
        else:
            got = fn(lo, hi, tuple(inc), rev)
        return True, got
    if name == "islice":
        args, rev = op[1], op[2]
        return True, c.islice(*args) if rev is None else c.islice(*args, reverse=rev)
    if name == "iter":
        return True, iter(c)
    if name == "reversed":
        return True, reversed(c)
    if name == "len":
        return True, len(c)
    if name == "key":
        return True, key_name(c.key)
    if name == "copy":
        return True, c.copy()
    if name == "copy.copy":
        return True, copy.copy(c)
    if name == "deepcopy":
        return True, copy.deepcopy(c)
    if name == "pickle":
        back = pickle.loads(pickle.dumps(c))
        return True, [back, back == c if kind != "SD" else dict(back) == dict(c), back is c]
    if name == "repr":
        return True, short_text(repr(c))
    if name == "clear":
        return True, c.clear()
    return False, None


def list_op(sc, c, op, kind):
    name = op[0]
    if name == "add":
        return c.add(val(op[1]))
    if name == "update":
        return c.update([val(x) for x in op[1]])
    if name == "discard":
        return c.discard(val(op[1]))
    if name == "remove":
        return c.remove(val(op[1]))
    if name == "pop":
        return c.pop(*op[1:])
    if name == "get":
        return c[val(op[1])]
    if name == "del":
        del c[val(op[1])]
        return None
    if name == "plus":
        return c + [val(x) for x in op[1]]
    if name == "rplus":
        return [val(x) for x in op[1]] + c
    if name == "iadd":
        before = c
        c += [val(x) for x in op[1]]
        return c is before
    if name == "mul":
        return c * op[1]
    if name == "rmul":
        return op[1] * c
    if name == "imul":
        before = c
        c *= op[1]
        return c is before
    if name == "cmp":
        return CMP[op[1]](c, other_seq(sc, c, op[2]))
    if name == "notimpl":
        which, v = op[1], val(op[2])
        if which == "setitem":
            c[0] = v
        elif which == "setslice":
            c[0:1] = [v]
        elif which == "append":
            c.append(v)
        elif which == "extend":
            c.extend([v])
        elif which == "insert":
            c.insert(0, v)
        else:
            c.reverse()
        return "returned"
    raise LookupError("unknown op " + name)


def set_op(sc, c, op, kind):
    name = op[0]
    if name in ("add", "discard", "remove"):
        return getattr(c, name)(val(op[1]))
    if name == "pop":
        return c.pop(*op[1:])
    if name == "get":
        return c[val(op[1])]
    if name == "del":
        del c[val(op[1])]
        return None
    if name in ("difference", "difference_update", "intersection", "intersection_update", "union", "update"):
        got = getattr(c, name)(*[other_iter(sc, x) for x in op[1:]])
        return [got, got is c]
    if name in ("symmetric_difference", "symmetric_difference_update", "isdisjoint", "issubset", "issuperset"):
        got = getattr(c, name)(other_iter(sc, op[1]))
        return [got, got is c]
    if name == "binop":
        sym, reflected, other = op[1], op[2], other_iter(sc, op[3])
        return BIN[sym](other, c) if reflected else BIN[sym](c, other)
    if name == "ibinop":
        before = c
        got = IBIN[op[1]](c, other_iter(sc, op[2]))
        return [got, got is before]
    if name == "cmp":
        kind2, payload = op[2]
        if kind2 == "self":
            other = set(c)
        elif kind2 == "selfplus":
            other = set(c) | {val(payload)}
        elif kind2 == "selfdrop":
            other = set(list(c)[1:])
        else:
            other = other_iter(sc, op[2])
        return CMP[op[1]](c, other)
    raise LookupError("unknown op " + name)


def view_run(sc, d, which, op):
    view = getattr(d, which)()
    name = op[0]
    conv = (lambda x: val(x))
    if name == "len":
        return len(view)
    if name == "contains":
        return conv(op[1]) in view
    if name in ("get", "gets"):
        return view[val(op[1])]
    if name in ("del", "dels"):
        del view[val(op[1])]
        return None
    if name == "index":
        return view.index(conv(op[1]))
    if name == "count":
        return view.count(conv(op[1]))
    if name == "reversed":
        return list(reversed(view))
    if name == "list":
        return list(view)
    if name == "repr":
        return short_text(repr(view))
    other = set(conv(x) for x in op[1])
    if name == "r-":
        return other - view
    if name == "isdisjoint":
        return view.isdisjoint(other)
    if name in ("eq", "le", "lt", "ge"):
        return CMP[name](view, other)
    return BIN[name](view, other)


def dict_op(sc, c, op, kind):
    name = op[0]
    if name == "set":
        c[val(op[1])] = val(op[2])
        return None
    if name == "getk":
        return c[val(op[1])]
    if name == "delk":
        del c[val(op[1])]
        return None
    if name == "dget":
        return c.get(*[val(x) for x in op[1:]])
    if name == "pop":
        return c.pop(*[val(x) for x in op[1:]])
    if name in ("popitem", "peekitem"):
        return getattr(c, name)(*op[1:])
    if name == "setdefault":
        return c.setdefault(*[val(x) for x in op[1:]])
    if name == "update":
        mode, items, kw = op[1], [(val(k), val(v)) for k, v in op[2]], {k: val(v) for k, v in op[3].items()}
        if mode == "dict":
            return c.update(dict(items))
        if mode == "pairs":
            return c.update(items)
        if mode == "kw":
            return c.update(**kw)
        if mode == "both":
            return c.update(items, **kw)
        return c.update(sc.SortedDict(items))
    if name in ("or", "ror", "ior"):
        items = [(val(k), val(v)) for k, v in op[2]]
        other = {"dict": dict, "sd": sc.SortedDict, "list": list}[op[1]](items)
        if name == "or":
            return c | other
        if name == "ror":
            return other | c
        before = c
        c |= other
        return c is before
    if name == "fromkeys":
        return type(c).fromkeys([val(x) for x in op[1]], *[val(x) for x in op[2:]])
    if name == "view":
        return view_run(sc, c, op[1], op[2])
    if name == "iloc":
        return c.iloc[val(op[1])]
    if name == "eq":
        items = [(val(k), val(v)) for k, v in op[2]]
        if op[1] == "self":
            other = dict(c)
        elif op[1] == "list":
            other = items
        else:
            other = {"dict": dict, "sd": sc.SortedDict}[op[1]](items)
        return [c == other, c != other]
    if name == "recurse":
        c[0] = c
        text = short_text(repr(c))
        del c[0]
        return text
    raise LookupError("unknown op " + name)


def run_prog(sc, spec, ops):
    kind = spec[0]
    out = []
    try:
        c = make_container(sc, spec)
        out.append(dump(["init", type(c).__name__, snapshot(c, kind)]))
    except Exception as exc:
        return ["!" + type(exc).__name__]
    specific = {"SL": list_op, "SKL": list_op, "SS": set_op, "SD": dict_op}[kind]
    for op in ops:
        try:
            done, got = common_op(sc, c, op, kind)
            if not done:
                got = specific(sc, c, op, kind)
            out.append(dump(enc(got)))
        except Exception as exc:
            out.append("!" + type(exc).__name__)
    return out


def public_names(obj):
    return sorted(n for n in dir(obj) if not n.startswith("_"))


def run_surface(sc):
    out = {"version": sc.__version__, "all": sc.__all__, "title": sc.__title__, "build": sc.__build__, "license": sc.__license__,
           "alias": sc.SortedListWithKey is sc.SortedKeyList, "load": sc.SortedList.DEFAULT_LOAD_FACTOR}
    for name in sc.__all__:
        cls = getattr(sc, name)
        out[name] = [cls.__name__, [b.__name__ for b in cls.__mro__], public_names(cls)]
    for cls, args in ((sc.SortedList, ([3, 1],)), (sc.SortedKeyList, ([3, 1], operator.neg)), (sc.SortedSet, ([3, 1],)), (sc.SortedDict, ({3: 1},))):
        inst = cls(*args)
        out[cls.__name__ + "-instance"] = [hasattr(inst, n) for n in ("_check", "_reset", "_lists", "_maxes", "_index", "_load", "_len", "_offset", "_keys", "_key", "_list", "_set", "_build_index", "_pos", "_loc", "_expand", "_delete")]
    sl = sc.SortedList([1])
    out["new"] = [type(sc.SortedList([1], key=abs)).__name__, type(sc.SortedKeyList([1])).__name__, key_name(sc.SortedKeyList().key), sl.key, sc.SortedSet().key, sc.SortedDict().key]
    return dump(out)


def run_recursive(sc, which):
    if which == "SL":
        c = sc.SortedList()
        c.add(c)
    elif which == "SKL":
        c = sc.SortedKeyList(key=len)
        c.add(c)
    elif which == "SLlists":
        c = sc.SortedList([1, 2])
        c._lists[-1].append(c)
    elif which == "SD":
        c = sc.SortedDict({1: 2})
        c[0] = c
    else:
        c = sc.SortedSet([1])
        try:
            c.add(c)
        except TypeError:
            return "TypeError"
    return short_text(repr(c))


def run_subclass(sc, which, first, second):
    a, b = [val(x) for x in first], [val(x) for x in second]
    out = []
    if which == "SL":
        class Sub(sc.SortedList):
            pass
        c = Sub(a)
        steps = [lambda: c.copy(), lambda: c + b, lambda: c * 2, lambda: repr(c), lambda: Sub(a, key=abs), lambda: type(Sub()).__name__]
    elif which == "SKL":
        class Sub(sc.SortedKeyList):
            pass
        c = Sub(a, key=operator.neg)
        steps = [lambda: c.copy(), lambda: c + b, lambda: c * 2, lambda: repr(c), lambda: Sub(a), lambda: type(Sub(a, key=abs)).__name__]
    elif which == "SS":
        class Sub(sc.SortedSet):
            pass
        c = Sub(a)
        steps = [lambda: c.copy(), lambda: c | b, lambda: c - b, lambda: c & b, lambda: c ^ b, lambda: repr(c), lambda: c.union(b, a), lambda: list(c.keys() if hasattr(c, "keys") else [])]
    else:
        class Sub(sc.SortedDict):
            pass
        c = Sub(abs, [(x, 1) for x in a])
        steps = [lambda: c.copy(), lambda: Sub.fromkeys(b), lambda: repr(c), lambda: c | {x: 2 for x in b}, lambda: {x: 3 for x in b} | c, lambda: c.keys() & set(b)]
    for step in steps:
        try:
            got = step()
            out.append(dump([type(got).__name__, enc(got)]))
        except Exception as exc:
            out.append("!" + type(exc).__name__)
    return out


def run_huge(sc, kind, n, load, ops):
    if kind == "SKL":
        c = sc.SortedKeyList(range(n), key=operator.neg)
    elif kind == "SS":
        c = sc.SortedSet(range(n))
    elif kind == "SL":
        c = sc.SortedList(range(n))
    else:
        c = sc.SortedDict((i, -i) for i in range(n))
    if load:
        c._reset(load)
    seq = getattr(c, kind[2:])() if kind in ("SDkeys", "SDvalues", "SDitems") else c
    out = []
    for op in ops:
        name, arg = op[0], val(op[1]) if len(op) > 1 else None
        try:
            if name == "gets" or name == "geti":
                got = seq[arg] if kind != "SD" else c.peekitem(arg) if name == "geti" else list(c.keys()[arg])
            elif name == "dels" or name == "deli":
                if kind == "SD":
                    del c.keys()[arg]
                else:
                    del seq[arg]
                got = None
            elif name == "islice":
                got = list(c.islice(op[1], op[2]) if op[3] is None else c.islice(op[1], op[2], reverse=op[3]))
            else:
                got = c.popitem(arg) if kind.startswith("SD") else c.pop(arg)
            out.append(dump([type(got).__name__, enc(got)]))
        except Exception as exc:
            out.append("!" + type(exc).__name__)
        out.append(dump([len(c), enc(list(seq))]))
    try:
        c._check()
        out.append("checked")
    except Exception as exc:
        out.append("!" + type(exc).__name__)
    return out


def run(case):
    import sortedcontainers as sc

    case = [case[0]] + json.loads(case[1])
    name = case[0]
    if name == "surface":
        return run_surface(sc)
    if name == "recursive":
        return run_recursive(sc, case[1])
    if name == "subclass":
        return run_subclass(sc, case[1], case[2], case[3])
    if name == "huge":
        return run_huge(sc, case[1], case[2], case[3], case[4])
    return run_prog(sc, case[1], case[3])
