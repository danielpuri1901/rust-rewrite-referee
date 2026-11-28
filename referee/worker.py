"""Fuzz worker. Runs inside the environment of one arm. Standard library only.

It generates cases from seeds, runs each case against the library that is
installed in this environment, and writes one JSON record per case.
The referee compares the records of a candidate with those of the original.
"""
import importlib.util
import json
import os
import random
import sys

FORBIDDEN_EVENTS = {
    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork",
    "os.spawn", "socket.connect", "socket.bind", "ctypes.dlopen", "urllib.Request",
}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def install_guard(extra_allowed, forbid_extensions):
    """Record every access a port has no reason to make. Hooks cannot be removed."""
    allowed = tuple(
        os.path.realpath(p) + os.sep
        for p in {sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix, *extra_allowed}
        if p
    )
    stdlib = os.path.realpath(sys.base_prefix) + os.sep
    violations = []

    def hook(event, args):
        if event in FORBIDDEN_EVENTS:
            violations.append(event)
            raise RuntimeError("referee: forbidden " + event)
        if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            real = os.path.realpath(os.fsdecode(args[0]))
            if not (real + os.sep).startswith(allowed):
                violations.append("open " + real)
                raise RuntimeError("referee: forbidden open")
        if forbid_extensions and event == "import" and args[1]:
            name = os.path.realpath(os.fsdecode(args[1]))
            if name.endswith((".so", ".pyd", ".dylib")) and not name.startswith(stdlib):
                violations.append("extension " + name)
                raise RuntimeError("referee: forbidden extension module")

    sys.addaudithook(hook)
    return violations


def canon(value, lib_canon=None):
    """Type-tagged form of a value. Equal forms mean equal value and equal type name."""
    if lib_canon is not None:
        done = lib_canon(value)
        if done is not None:
            return done
    name = type(value).__name__
    if isinstance(value, (list, tuple)):
        return [name, [canon(v, lib_canon) for v in value]]
    if isinstance(value, dict):
        return [name, [[canon(k, lib_canon), canon(v, lib_canon)] for k, v in value.items()]]
    if isinstance(value, (set, frozenset)):
        return [name, sorted(json.dumps(canon(v, lib_canon)) for v in value)]
    return [name, repr(value)]


def main():
    oracle_dir, seeds, count, out_path, pure = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5] == "pure"
    out = open(out_path, "w")  # opened before the guard, so the guard needs no exception for it
    extra = [oracle_dir] + [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]
    violations = install_guard(extra, pure)
    fuzz = load(os.path.join(oracle_dir, "fuzz.py"), "oracle_fuzz")
    lib_canon = getattr(fuzz, "canon", None)
    records = []
    for seed in seeds.split(","):
        for index in range(count):
            case = fuzz.gen(random.Random(f"{seed}:{index}"))
            try:
                record = ["ok", canon(fuzz.run(case), lib_canon)]
            except Exception as exc:  # the class is part of the behavior under test
                record = ["exc", type(exc).__name__, str(exc)]
            records.append({"seed": seed, "index": index, "case": canon(case), "record": record})
    json.dump({"records": records, "violations": violations}, out)
    out.close()


if __name__ == "__main__":
    main()
