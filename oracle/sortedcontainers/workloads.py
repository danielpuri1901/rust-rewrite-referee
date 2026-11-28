"""Timing workloads for sortedcontainers, modelled on upstream's tests/benchmark_sortedlist.py,
benchmark_sorteddict.py and benchmark_sortedset.py.

The size is the number of elements. make() returns plain lists of ints, built
without the library. run() builds the container from those lists, runs the
mixed operations and returns a small tuple of lengths, sums and sampled
elements, so the digest covers the results without the referee hashing whole
containers. run() never changes its input.
"""
import sortedcontainers

SIZES = {"S": 100, "M": 3000, "L": 100000}
WALL_COUNTS = {"S": 8000, "M": 250, "L": 6}  # calls in the wall-clock check; about half a second for the original


def make_list(rng, size):
    """Initial values, then `size` operations: 0 add, 1 contains, 2 bisect_left, 3 getitem, 4 discard."""
    span = size * 4
    init = [rng.randrange(span) for _ in range(size)]
    codes = [rng.randrange(5) for _ in range(size)]
    values = [rng.randrange(span) for _ in range(size)]
    return [init, codes, values]


def run_list(data):
    init, codes, values = data
    sl = sortedcontainers.SortedList()
    sl.update(init)
    add, contains, bisect_left, discard = sl.add, sl.__contains__, sl.bisect_left, sl.discard
    found = positions = picked = 0
    for code, value in zip(codes, values):
        if code == 0:
            add(value)
        elif code == 1:
            found += contains(value)
        elif code == 2:
            positions += bisect_left(value)
        elif code == 3:
            picked += sl[value % len(sl)]
        else:
            discard(value)
    n = len(sl)
    return (n, found, positions, picked, sl[0], sl[n // 3], sl[-1], sl.count(values[0]), sl.index(sl[n // 2]))


def make_dict(rng, size):
    """Keys to insert, keys to look up, peekitem positions, keys to delete, and an irange window."""
    span = size * 4
    keys = [rng.randrange(span) for _ in range(size)]
    lookups = [rng.randrange(span) for _ in range(size)]
    peeks = [rng.randrange(-size // 2, size // 2) for _ in range(max(size // 10, 1))]
    deletes = [rng.randrange(span) for _ in range(size // 2)]
    low = rng.randrange(span)
    return [keys, lookups, peeks, deletes, [low, low + span // 4]]


def run_dict(data):
    keys, lookups, peeks, deletes, window = data
    sd = sortedcontainers.SortedDict()
    for key in keys:
        sd[key] = key * 3
    hits = total = 0
    for key in lookups:
        if key in sd:
            hits += 1
            total += sd[key]
    peeked = 0
    for index in peeks:
        if -len(sd) <= index < len(sd):
            peeked += sd.peekitem(index)[1]
    removed = 0
    for key in deletes:
        removed += sd.pop(key, 0)
    scan = sum(sd.irange(window[0], window[1]))
    n = len(sd)
    return (n, hits, total, peeked, removed, scan, sd.peekitem(0) if n else None, sd.peekitem(-1) if n else None, sd.bisect_left(window[0]))


def make_set(rng, size):
    """Two overlapping lists of values and positions for index lookups."""
    span = size * 3
    first = [rng.randrange(span) for _ in range(size)]
    second = [rng.randrange(span) for _ in range(size)]
    probes = [rng.randrange(span) for _ in range(max(size // 10, 1))]
    return [first, second, probes]


def run_set(data):
    first, second, probes = data
    a = sortedcontainers.SortedSet(first)
    b = sortedcontainers.SortedSet(second)
    union = a | b
    inter = a & b
    diff = a - b
    sym = a ^ b
    a.update(second[: len(second) // 4])
    b.difference_update(first[: len(first) // 4])
    located = 0
    for value in probes:
        position = union.bisect_left(value)
        if position < len(union):
            located += union[position]
        if value in inter:
            located += inter.index(value)
    n = len(union)
    return (len(a), len(b), n, len(inter), len(diff), len(sym), located, union[0], union[n // 2], union[-1], sym[len(sym) // 3] if sym else None)


WORKLOADS = {
    "sortedlist_mixed": (make_list, run_list),
    "sorteddict_mixed": (make_dict, run_dict),
    "sortedset_algebra": (make_set, run_set),
}
