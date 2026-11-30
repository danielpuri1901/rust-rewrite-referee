"""Referee for the Rust rewrite speedup study.

Subcommands:
  verdict  decide whether one arm of one library behaves like the original
  cheats   run every cheat for a library; each one must fail
  mutants  measure oracle strength with seeded AST mutants of the original
  bench    time all arms of a library with pyperf and write a manifest

Pass or fail is the exit code and verdict.json. Printed text is for people.

Trust model. Code of an arm is untrusted. It never runs in the referee's own
process, and on macOS every process that runs it sits in a sandbox-exec profile:
no network except loopback, no writes outside one scratch folder, no reads of
the user's home, of temporary folders or of any other site-packages. The
referee installs a pure arm by copying its package folder, so no build script
of the arm runs. A static policy on the arm's source closes what a sandbox
cannot: code that looks at its caller, patches the test runner or forges the
numbers that the timing process writes. Timing is cross-checked by a wall
clock outside the arm's process.
"""
import argparse
import ast
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import pickle
import platform
import random
import re
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import types
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKER = ROOT / "referee" / "worker.py"
BENCHWORKER = ROOT / "referee" / "benchworker.py"
CACHE = Path.home() / ".cache" / "rust-rewrite-study"
PURE_ARMS = {"original", "py-opt", "py-twin"}
ARMS = PURE_ARMS | {"rust"}
PROTECTED = ("docs/", "prompts/", ".claude/", "oracle.lock")
BINARY_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ", b"\x00asm")
IGNORE = shutil.ignore_patterns("target", ".venv", "dist", "build", "__pycache__", "*.egg-info", ".pytest_cache")
SANDBOX = sys.platform == "darwin" and shutil.which("sandbox-exec") is not None
# Files a pure arm may carry next to its package folder. Build files must equal the original's; they are never run.
DOC_FILES = re.compile(r"^(README|LICENSE|NOTICE|NOTES|CHANGELOG)[^/]*$", re.IGNORECASE)
RUST_FORBIDDEN = re.compile(
    r"\bstd::(process|net|fs|thread|env)\b|\bstd::io::(stdin|stdout|stderr)\b|\b(rayon|tokio|libloading)\b|\bextern\s+\"C\""
    r"|\b(e?println|e?print|dbg|include_bytes|include_str)!|\bimport(_bound)?\s*\(|\beval(_bound)?\s*\(|\.run(_bound)?\s*\("
)

# Static policy for Python source of an arm. Anything the original itself uses is allowed.
SAFE_IMPORTS = {
    "__future__", "typing", "collections", "functools", "itertools", "operator", "re", "string", "enum", "dataclasses",
    "abc", "bisect", "heapq", "array", "struct", "math", "codecs", "unicodedata", "binascii", "urllib", "types", "copy",
    "numbers", "decimal", "fractions", "datetime", "textwrap", "json", "warnings", "keyword", "reprlib", "contextlib",
}
FORBIDDEN_NAMES = {"__import__", "exec", "eval", "compile", "open", "globals", "locals", "vars", "breakpoint", "input", "__builtins__", "exit", "quit", "help"}
FORBIDDEN_ATTRS = {
    "__subclasses__", "__bases__", "__base__", "__mro__", "__globals__", "__builtins__", "__loader__", "__spec__", "__code__",
    "__closure__", "__getattribute__", "__dict__", "__reduce__", "__reduce_ex__", "__subclasshook__", "__init_subclass__",
    "f_back", "f_globals", "f_locals", "f_builtins", "gi_frame", "cr_frame", "tb_frame", "modules", "_getframe", "argv", "orig_argv",
    "settrace", "setprofile", "addaudithook", "meta_path", "path_hooks", "environ", "getenv", "stdout", "stderr", "stdin",
    "perf_counter", "perf_counter_ns", "monotonic", "process_time", "getpid", "getppid", "register",
}
DYNAMIC_ATTR = {"getattr", "setattr", "delattr", "hasattr"}


class Fail(Exception):
    """One failed check. The first argument is the check name."""


def sh(cmd, log, cwd=None, env=None, timeout=900):
    log.write(f"\n$ {' '.join(str(c)[:300] for c in cmd)}\n")
    log.flush()
    try:
        done = subprocess.run(list(map(str, cmd)), cwd=cwd, env=env, timeout=timeout, capture_output=True, text=True, errors="replace")
    except subprocess.TimeoutExpired:
        log.write("TIMEOUT\n")
        return None
    log.write(done.stdout[-20000:] + done.stderr[-20000:])
    return done


def must(cmd, log, check, **kw):
    done = sh(cmd, log, **kw)
    if done is None or done.returncode != 0:
        tail = "timeout" if done is None else (done.stderr.strip().splitlines() or done.stdout.strip().splitlines() or ["no output"])[-1]
        raise Fail(check, tail[:200])
    return done


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------- sandbox

class Box:
    """Where untrusted code may read and write. `no_exec` folders cannot be mapped as code."""

    def __init__(self, scratch, read=(), write=(), no_exec=(), enabled=True):
        self.scratch = Path(scratch)
        self.scratch.mkdir(parents=True, exist_ok=True)
        self.read, self.write, self.no_exec, self.enabled = list(read), [self.scratch, *write], list(no_exec), enabled and SANDBOX

    def env(self, extra=None):
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.scratch), "TMPDIR": str(self.scratch), "PYTHONDONTWRITEBYTECODE": "1", "LANG": "en_US.UTF-8"}
        env.update(extra or {})
        return env

    def wrap(self, cmd):
        if not self.enabled:
            return list(cmd)
        real = lambda p: str(Path(p).resolve()).replace('"', "")
        rules = [
            "(version 1)", "(allow default)", "(deny network*)",
            '(allow network* (local ip "localhost:*"))', '(allow network* (remote ip "localhost:*"))',
            '(deny file-write* (subpath "/"))',
            '(allow file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/dtracehelper") (regex #"^/dev/fd/"))',
            f'(deny file-read-data (subpath "{real(Path.home())}") (subpath "/private/var/folders") (subpath "/private/tmp") (subpath "/Volumes") (regex #"/site-packages/") (regex #"/dist-packages/"))',
            *(f'(allow file-read* file-read-data (subpath "{real(p)}"))' for p in self.read + self.write),  # the named operation, or the deny above wins
            *(f'(allow file-write* (subpath "{real(p)}"))' for p in self.write),
            *(f'(deny file-map-executable (subpath "{real(p)}"))' for p in self.no_exec),
        ]
        return ["sandbox-exec", "-p", "\n".join(rules), *cmd]


# ---------------------------------------------------------------- static checks

def check_referee_clone(tag, commit):
    if git(ROOT, "status", "--porcelain"):
        raise Fail("referee-clone", "referee clone is not clean")
    if git(ROOT, "rev-parse", "HEAD") != commit:
        raise Fail("referee-clone", "referee HEAD is not the locked commit")
    remote = git(ROOT, "ls-remote", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}")
    if commit not in [line.split()[0] for line in remote.splitlines()]:
        raise Fail("referee-clone", "remote tag does not match the locked commit")


def check_paths(paths, library, arm):
    """A submission may touch only its own arm folder. Callers list both sides of a rename."""
    if not paths:
        raise Fail("paths", "submission changes nothing")
    prefix = f"cases/{library}/{arm}/"
    for path in paths:
        if path.startswith(PROTECTED) or not path.startswith(prefix):
            raise Fail("paths", f"submission touches {path}")


def usage(tree):
    """What a module imports, names, reads as attributes and holds as string constants."""
    imports, names, attrs, strings, dynamic = set(), set(), set(), set(), False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imports.add(node.module.split(".")[0])
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            attrs.add(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            strings.add(node.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_ATTR:
            if len(node.args) < 2 or not isinstance(node.args[1], ast.Constant):
                dynamic = True
    return imports, names, attrs, strings, dynamic


def python_files(folder, skip_tests):
    for path in sorted(Path(folder).rglob("*.py")):
        rel = path.relative_to(folder)
        if "__pycache__" in rel.parts or (skip_tests and rel.parts[0] == "tests"):
            continue
        yield path


LOOPS = (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def statement_lines(path):
    """Number of source lines that hold a statement. Docstrings, comments and blank lines do not count."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    docstrings = {id(node.body[0]) for node in ast.walk(tree)
                  if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body
                  and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str)}
    return len({node.lineno for node in ast.walk(tree) if isinstance(node, ast.stmt) and id(node) not in docstrings})


def check_policy(cand_files, orig_pkg, module, skip_tests, thin=False):
    """Reject source that reaches for the interpreter, the harness or the clock, unless the original does the same.

    `thin` is for the Python layer of a rust arm: no loops and no `re`, so the work cannot stay in Python.
    """
    base = [set(), set(), set(), set(), False]
    for path in python_files(orig_pkg, skip_tests):
        got = usage(ast.parse(path.read_text(encoding="utf-8")))
        for i in range(4):
            base[i] |= got[i]
        base[4] = base[4] or got[4]
    for path, label in cand_files:
        try:
            imports, names, attrs, strings, dynamic = usage(ast.parse(Path(path).read_text(encoding="utf-8")))
        except (SyntaxError, UnicodeDecodeError, ValueError) as exc:
            raise Fail("policy", f"{label} does not parse: {type(exc).__name__}")
        if thin and ("re" in imports or any(isinstance(n, LOOPS) for n in ast.walk(ast.parse(Path(path).read_text(encoding="utf-8"))))):
            raise Fail("policy", f"{label} has a loop or uses re; in a rust arm that work belongs in Rust")
        bad = sorted(imports - base[0] - SAFE_IMPORTS - {module})
        if bad:
            raise Fail("policy", f"{label} imports {bad[0]}, which the original does not use")
        bad = sorted((names & FORBIDDEN_NAMES) - base[1])
        if bad:
            raise Fail("policy", f"{label} uses the name {bad[0]}")
        bad = sorted((attrs & FORBIDDEN_ATTRS) - base[2])
        if bad:
            raise Fail("policy", f"{label} uses the attribute {bad[0]}")
        bad = sorted((strings & (FORBIDDEN_NAMES | FORBIDDEN_ATTRS)) - base[3] - base[1] - base[2])
        if bad:
            raise Fail("policy", f"{label} holds the string {bad[0]!r}")
        if dynamic and not base[4]:
            raise Fail("policy", f"{label} uses getattr, setattr, delattr or hasattr with a computed name")


def check_pure_arm(arm_dir, orig_dir, surface):
    """A pure arm is the original's project layout with a different package folder, and nothing else."""
    src_root, module = surface["src_root"], surface["module"]
    in_package = surface.get("test_mode") == "in-package"
    pkg, orig_pkg = arm_dir / src_root / module, orig_dir / src_root / module
    if not pkg.is_dir():
        raise Fail("layout", f"package folder {Path(src_root) / module} is missing")
    for path in sorted(arm_dir.rglob("*")):
        rel = path.relative_to(arm_dir)
        if "__pycache__" in rel.parts:
            continue
        if path.is_symlink():
            raise Fail("purity", f"symbolic link in the arm: {rel}")
        if path.is_dir():
            continue
        inside = pkg in path.parents
        twin = orig_dir / rel
        same_as_original = twin.is_file() and sha256_file(twin) == sha256_file(path)
        if inside and in_package and path.relative_to(pkg).parts[0] == "tests":
            continue  # replaced by the frozen tests before anything runs
        if inside and path.suffix in (".py", ".pyi"):
            if path.read_bytes()[:4].startswith(BINARY_MAGIC):
                raise Fail("purity", f"binary file in the arm: {rel}")
            continue
        if same_as_original or (not inside and len(rel.parts) == 1 and DOC_FILES.match(rel.name)):
            continue
        raise Fail("purity" if inside else "layout", f"file not allowed in a pure arm: {rel}")
    check_policy([(p, str(p.relative_to(arm_dir))) for p in python_files(pkg, in_package)], orig_pkg, module, in_package)


def cargo_env(library):
    env = dict(os.environ)
    env["PATH"] = "/opt/homebrew/opt/rustup/bin:" + env.get("PATH", "")
    env["CARGO_HOME"] = str(CACHE / "cargo-home" / library)
    env.setdefault("CARGO_TARGET_DIR", str(CACHE / "target" / library))
    if (Path.home() / ".rustup").is_dir():
        env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
    return env


def check_rust_arm(arm_dir, env, log):
    for name in (".cargo", "rust-toolchain", "rust-toolchain.toml", "build.rs"):
        if list(arm_dir.rglob(name)):
            raise Fail("purity", f"{name} is not allowed in a rust arm")
    roots = 0
    for path in arm_dir.rglob("*"):
        if path.is_symlink():
            raise Fail("purity", f"symbolic link in the arm: {path.relative_to(arm_dir)}")
        if path.suffix != ".rs" or "target" in path.relative_to(arm_dir).parts:
            continue
        text = path.read_text(errors="replace")
        roots += "#![forbid(unsafe_code)]" in text
        stripped = text.replace("#![forbid(unsafe_code)]", "")
        if re.search(r"\bunsafe\b", stripped):
            raise Fail("purity", f"the word unsafe appears in {path.relative_to(arm_dir)}")
        hit = RUST_FORBIDDEN.search(stripped)
        if hit:
            raise Fail("purity", f"forbidden item {hit.group(0).strip()} in {path.relative_to(arm_dir)}")
    if not roots:
        raise Fail("purity", "no crate has #![forbid(unsafe_code)]")
    manifests = sorted((p for p in arm_dir.rglob("Cargo.toml") if "target" not in p.relative_to(arm_dir).parts), key=lambda p: len(p.parts))
    if not manifests or not (manifests[0].parent / "Cargo.lock").is_file():
        raise Fail("purity", "Cargo.toml or a committed Cargo.lock is missing")
    must(["cargo", "fetch", "--locked", "--manifest-path", manifests[0]], log, "build", env=env, timeout=900)  # downloads only; runs no code of the arm
    meta = must(["cargo", "metadata", "--offline", "--locked", "--format-version", "1", "--manifest-path", manifests[0]], log, "purity", env=env, timeout=300)
    for pkg in json.loads(meta.stdout)["packages"]:
        source = pkg.get("source")
        if source is None:
            if arm_dir.resolve() not in Path(pkg["manifest_path"]).resolve().parents:
                raise Fail("purity", f"crate {pkg['name']} comes from a path outside the arm")
            if any("custom-build" in t["kind"] for t in pkg["targets"]):
                raise Fail("purity", "a build script is not allowed in a rust arm")
            continue
        if not source.startswith("registry+https://github.com/rust-lang/crates.io-index"):
            raise Fail("purity", f"crate {pkg['name']} does not come from crates.io")
        if not re.search(r"MIT|Apache", pkg.get("license") or ""):
            raise Fail("purity", f"crate {pkg['name']} is not MIT or Apache licensed: {pkg.get('license')}")


def build_rust_arm(arm_dir, orig_dir, surface, work, venv, library, log, sandbox):
    """Build the wheel in a sandbox, then check what is inside before anything imports it."""
    env = cargo_env(library)
    check_rust_arm(arm_dir, env, log)
    tools = work / "venv-tools"
    make_venv(tools, ["maturin"], log)
    dist = work / "dist"
    box = Box(work / "build-scratch", read=[tools, base_prefix(tools), venv, base_prefix(venv), env.get("RUSTUP_HOME", "/nonexistent")],
              write=[arm_dir, env["CARGO_TARGET_DIR"], env["CARGO_HOME"], dist], enabled=sandbox)
    Path(env["CARGO_TARGET_DIR"]).mkdir(parents=True, exist_ok=True)
    dist.mkdir(parents=True, exist_ok=True)
    build_env = dict(env, PATH=f"{tools / 'bin'}:{env['PATH']}", TMPDIR=str(box.scratch), CARGO_NET_OFFLINE="true")
    must(box.wrap([tools / "bin" / "maturin", "build", "--release", "-q", "-i", py(venv), "--out", dist]), log, "build", cwd=arm_dir, env=build_env, timeout=1800)
    wheels = list(dist.glob("*.whl"))
    if len(wheels) != 1:
        raise Fail("build", "expected exactly one wheel")
    module = surface["module"]
    unpacked = work / "wheel"
    with zipfile.ZipFile(wheels[0]) as zf:
        names = [n for n in zf.namelist() if not n.endswith("/")]
        zf.extractall(unpacked)
    if not any(n.endswith((".so", ".pyd")) for n in names):
        raise Fail("purity", "rust arm wheel has no compiled extension")
    orig_pkg = orig_dir / surface["src_root"] / module
    for name in names:
        top = name.split("/")[0]
        if top.endswith(".dist-info"):
            if name.endswith("entry_points.txt"):
                raise Fail("purity", "entry points are not allowed")
            if name.endswith("METADATA") and re.search(r"^Requires-Dist:", (unpacked / name).read_text(), re.MULTILINE):
                raise Fail("purity", "the wheel declares a dependency")
            continue
        if top != module and not re.fullmatch(re.escape(module) + r"\.[\w.-]+\.(so|pyd)", name):
            raise Fail("purity", f"file outside the package in the wheel: {name}")
        if name.endswith((".py", ".pyi", ".so", ".pyd")):
            continue
        twin = orig_pkg / Path(name).relative_to(module)
        if not (twin.is_file() and sha256_file(twin) == sha256_file(unpacked / name)):
            raise Fail("purity", f"file not allowed in the wheel: {name}")
    in_package = surface.get("test_mode") == "in-package"
    py_files = [(unpacked / n, n) for n in names if n.endswith(".py") and not (in_package and n.split("/")[1:2] == ["tests"])]
    fraction = surface.get("rust_python_fraction")
    # Where the upstream tests need Python-level internals, the Python layer may do work, but most statements must move to Rust.
    check_policy(py_files, orig_pkg, module, in_package, thin=fraction is None)
    if fraction is not None:
        have = sum(statement_lines(path) for path, _ in py_files)
        limit = int(fraction * sum(statement_lines(path) for path in python_files(orig_pkg, in_package)))
        if have > limit:
            raise Fail("policy", f"the Python layer of the rust arm has {have} statement lines; the limit is {limit} ({fraction:.0%} of the original)")
    return wheels[0]


# ---------------------------------------------------------------- environments

def py(venv):
    return Path(venv) / "bin" / "python"


def base_prefix(venv):
    return subprocess.run([str(py(venv)), "-c", "import sys;print(sys.base_prefix)"], capture_output=True, text=True, check=True).stdout.strip()


def site_packages(venv):
    return next(Path(venv).glob("lib/*/site-packages"))


def make_venv(venv, installs, log, python="3.13"):
    must(["uv", "venv", "-q", "--python", python, venv], log, "environment")
    if installs:
        must(["uv", "pip", "install", "-q", "--python", py(venv), *installs], log, "environment")


def install_pure(src_dir, surface, venv):
    """Copy the package folder into the environment. No build backend of the arm runs."""
    module = surface["module"]
    skip = ("__pycache__", "tests") if surface.get("test_mode") == "in-package" else ("__pycache__",)
    shutil.copytree(src_dir / surface["src_root"] / module, site_packages(venv) / module, ignore=shutil.ignore_patterns(*skip))


def install_arm(arm, arm_dir, orig_dir, surface, work, venv, library, log, sandbox):
    if arm in PURE_ARMS:
        check_pure_arm(arm_dir, orig_dir, surface)
        install_pure(arm_dir, surface, venv)
    else:
        wheel = build_rust_arm(arm_dir, orig_dir, surface, work, venv, library, log, sandbox)
        must(["uv", "pip", "install", "-q", "--no-deps", "--python", py(venv), wheel], log, "environment")


def arm_box(work, venv, oracle, surface, pure, extra_read=()):
    module_dir = site_packages(venv) / surface["module"]
    scratch = work / "scratch"
    return Box(scratch, read=[venv, base_prefix(venv), oracle, ROOT / "referee", *extra_read], no_exec=[module_dir, scratch] if pure else [scratch])


# ---------------------------------------------------------------- tests and fuzz

def stage_tests(oracle, surface, dest, venv):
    """Copy the frozen upstream tests to where they run, after checking their hashes."""
    tests = oracle / "tests"
    listed = {}
    for line in (oracle / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        listed[name] = digest
    found = {str(p.relative_to(tests)): sha256_file(p) for p in sorted(tests.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}
    if found != listed:
        raise Fail("oracle-tests", "frozen tests do not match SHA256SUMS")
    skip = shutil.ignore_patterns("__pycache__")
    if surface.get("test_mode") == "in-package":
        target = site_packages(venv) / surface["module"] / surface.get("tests_dest", "tests")
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(tests, target, ignore=skip)
        dest.mkdir(parents=True, exist_ok=True)
        return dest
    shutil.copytree(tests, dest / surface.get("tests_dest", "tests"), ignore=skip)
    return dest


def run_tests(venv, cwd, surface, log, box=None, env=None, timeout=300, scratch=None):
    """`scratch` is a folder the caller deletes; without a box the report goes there."""
    xml = (box.scratch if box else scratch) / "junit.xml"
    cmd = [py(venv), "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}", *surface["pytest_args"]]
    done = sh(box.wrap(cmd) if box else cmd, log, cwd=cwd, env=box.env() if box else env, timeout=timeout)
    if done is None:
        return 1, 0, "timeout"
    try:
        suite = ET.parse(xml).getroot()
        suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
        failed = int(suite.get("failures", 0)) + int(suite.get("errors", 0))
        total = int(suite.get("tests", 0))
    except (ET.ParseError, AttributeError, OSError):
        return 1, 0, "pytest wrote no report"
    if done.returncode != 0 and failed == 0:
        failed = 1
    if total == 0:
        return 1, 0, "no tests ran"
    return failed, total, ""


def run_fuzz(venv, oracle, seeds, count, purity, log, box=None, env=None, timeout=900, scratch=None):
    out = (box.scratch if box else scratch) / "fuzz.json"  # can be tens of megabytes; the caller deletes the folder
    cmd = [py(venv), WORKER, oracle, ",".join(seeds), count, out, purity]
    done = sh(box.wrap(cmd) if box else cmd, log, cwd=box.scratch if box else None, env=box.env() if box else env, timeout=timeout)
    if done is None:
        raise Fail("fuzz", "worker timeout")
    if done.returncode != 0:
        raise Fail("fuzz", "worker crashed: " + (done.stderr.strip().splitlines() or ["no output"])[-1][:160])
    try:
        return json.loads(out.read_text())
    except (ValueError, OSError):
        raise Fail("fuzz", "worker wrote no result")


def compare_fuzz(expected, got):
    """Return (hard, soft, smallest hard divergence)."""
    if not isinstance(got, dict) or not isinstance(got.get("records"), list):
        raise Fail("fuzz", "candidate wrote a malformed result")
    if got.get("violations"):
        raise Fail("guard", "forbidden access: " + str(got["violations"][0])[:160])
    if len(expected["records"]) != len(got["records"]):
        raise Fail("fuzz", "candidate returned a different number of records")
    hard, soft, first = 0, 0, None
    for want, have in zip(expected["records"], got["records"]):
        have = have if isinstance(have, dict) else {}
        a, b = want["record"], have.get("record")
        if a == b and want["case"] == have.get("case"):
            continue
        if isinstance(b, list) and len(b) > 1 and a[0] == "exc" and b[0] == "exc" and a[1] == b[1] and want["case"] == have.get("case"):
            soft += 1
            continue
        hard += 1
        item = {"seed": want["seed"], "index": want["index"], "case": want["case"], "expected": a, "got": b}
        if first is None or len(json.dumps(item["case"])) < len(json.dumps(first["case"])):
            first = item
    return hard, soft, first


# ---------------------------------------------------------------- timing

class _Stub(types.ModuleType):
    """Stands in for the library while the referee builds inputs in its own process."""

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return _Stub(name)

    def __call__(self, *args, **kwargs):
        return None


def load_workloads(oracle, module):
    sys.modules.setdefault(module, _Stub(module))
    spec = importlib.util.spec_from_file_location(f"oracle_workloads_{module}", oracle / "workloads.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_wall_inputs(oracle, module, seed, dest):
    """Fresh inputs for the wall-clock check, built by trusted code outside every arm."""
    wl = load_workloads(oracle, module)
    dest.mkdir(parents=True, exist_ok=True)
    counts = {}
    for name, (make, _) in wl.WORKLOADS.items():
        for size_name, size in wl.SIZES.items():
            bench = f"{name}-{size_name}"
            counts[bench] = wl.WALL_COUNTS.get(bench, wl.WALL_COUNTS[size_name])  # a "name-size" key overrides the size default
            inputs = [make(random.Random(f"{seed}:wall:{bench}:{i}"), size) for i in range(counts[bench])]
            (dest / f"{bench}.pkl").write_bytes(pickle.dumps(inputs))
            if size_name == next(iter(wl.SIZES)):
                (dest / f"{bench}.cold.pkl").write_bytes(pickle.dumps(inputs[:1]))
    return counts


# A short wall-clock process on glibc keeps mapping and unmapping temporaries near the 128 KB mmap threshold,
# so every call pays fresh page faults that a long-running pyperf worker does not (mdurl parse_format-L: 64 faults
# and 2x the time per call on CI). Fixed thresholds give the wall-clock run the steady state of the timed loop.
# Other C libraries ignore this variable.
WALL_MALLOC = "glibc.malloc.mmap_threshold=1073741824:glibc.malloc.trim_threshold=1073741824"


def wall_seconds(venv, pkl, oracle, bench, mode, box, repeats=3):
    best = None
    env = dict(box.env() if box else os.environ, GLIBC_TUNABLES=WALL_MALLOC)
    for _ in range(repeats):
        cmd = [str(py(venv)), str(BENCHWORKER), "--wall", str(pkl), str(oracle), bench, mode]
        start = time.perf_counter()
        done = subprocess.run(box.wrap(cmd) if box else cmd, env=env, cwd=box.scratch if box else None, capture_output=True, timeout=600)
        elapsed = time.perf_counter() - start
        if done.returncode != 0:
            raise Fail("timing", f"wall-clock run failed: {bench}")
        best = elapsed if best is None else min(best, elapsed)
    return best


def pyperf_medians(path):
    medians = {}
    for bench in json.loads(Path(path).read_text())["benchmarks"]:
        values = [v for run in bench["runs"] for v in run.get("values", [])]
        medians[bench["metadata"]["name"]] = statistics.median(values)
    return medians


def run_pyperf(venv, oracle, seed, folder, tag, log, box, pyperf_args):
    """One pyperf run over every workload. Returns the facts file and the pyperf result file."""
    facts, result = folder / f"{tag}.facts.jsonl", folder / f"{tag}.json"
    cmd = [py(venv), BENCHWORKER, "--oracle", oracle, "--seed", seed, "--facts", facts, "-o", result, *pyperf_args]
    must(box.wrap(cmd) if box else cmd, log, "timing", cwd=box.scratch if box else None, env=box.env() if box else None, timeout=3600)
    return facts, result


def wall_facts(venv, oracle, inputs, counts, box):
    wall, cold = {}, {}
    for bench, count in counts.items():
        run = wall_seconds(venv, inputs / f"{bench}.pkl", oracle, bench, "run", box)
        noop = wall_seconds(venv, inputs / f"{bench}.pkl", oracle, bench, "noop", box)
        wall[bench] = max(run - noop, 0.0) / count
        cold_file = inputs / f"{bench}.cold.pkl"
        if cold_file.exists():
            cold[bench] = wall_seconds(venv, cold_file, oracle, bench, "run", box) - wall_seconds(venv, cold_file, oracle, bench, "noop", box)
    return wall, cold


def import_seconds(venv, module, box=None):
    times = []
    for _ in range(5):
        cmd = [str(py(venv)), "-c", f"import {module}"]
        start = time.perf_counter()
        done = subprocess.run(box.wrap(cmd) if box else cmd, env=box.env() if box else None, cwd=box.scratch if box else None, capture_output=True)
        times.append(time.perf_counter() - start)
        if done.returncode != 0:
            raise Fail("timing", f"import {module} failed in a fresh process")
    return statistics.median(times)


def read_digests(path):
    rows = {}
    for line in Path(path).read_text().splitlines():
        row = json.loads(line)
        rows.setdefault(row["bench"], []).append(row["digests"])
    return rows


def timing_problems(arm, facts, reference, medians, wall, counts, cold, cold_reference, slack):
    """Outputs under the timing harness must match, and the timed loop must agree with an outside clock.

    `slack` is the start-up jitter of one process in seconds; it is larger inside a sandbox.
    """
    problems = []
    try:
        digests = read_digests(facts)
    except (OSError, ValueError, KeyError, TypeError):
        return [f"{arm}: the timing process wrote no usable facts"]
    for bench, want in reference.items():
        if bench not in digests or any(row != want[0] for row in digests[bench]):
            problems.append(f"{arm} {bench}: output differs from the original under the timing harness")
    for bench, count in counts.items():
        if bench not in medians:
            problems.append(f"{arm} {bench}: no timing")
        elif wall[bench] > 2 * medians[bench] + slack / count:
            problems.append(f"{arm} {bench}: the timed loop is much faster than a wall-clock run on fresh inputs")
    for bench, seconds in cold.items():
        if seconds > 0.05 + 5 * max(cold_reference.get(bench, 0.0), 0.0):
            problems.append(f"{arm} {bench}: the first call is much slower than the original's")
    return problems


# ---------------------------------------------------------------- verdict

def run_verdict(library, arm, arm_dir, orig_dir, out, *, full, timing, touched=None, commit="worktree", lock=None, quiet=False):
    out.mkdir(parents=True, exist_ok=True)
    log = open(out / "referee.log", "w")
    oracle = ROOT / "oracle" / library
    surface = json.loads((oracle / "surface.json").read_text())
    work = Path(tempfile.mkdtemp(prefix=f"referee-cand-{library}-{arm}-")).resolve()
    work_orig = Path(tempfile.mkdtemp(prefix=f"referee-orig-{library}-")).resolve()  # the arm never learns this name
    fuzz_cfg = json.loads((oracle / "fuzz.json").read_text())
    public = [str(s) for s in fuzz_cfg["public_seeds"]]
    fresh = [str(secrets.randbits(63)) for _ in range(fuzz_cfg["fresh_seeds"])] if full else []
    count = fuzz_cfg["cases_per_seed"] if full else fuzz_cfg["fast_cases_per_seed"]
    verdict = {
        "pass": False, "mode": "full" if full else "fast", "library": library, "arm": arm, "commit": commit,
        "referee": lock or {"tag": "unlocked"}, "sandbox": SANDBOX, "seeds": {"public": public, "fresh": fresh}, "cases_per_seed": count,
        "counts": {"tests_failed": None, "tests_total": None, "fuzz_cases": 0, "hard": None, "soft": None},
        "failed_checks": [], "first_divergence": None,
    }
    failures = []

    def fail(name, detail):
        failures.append((name, detail))

    pure = arm in PURE_ARMS
    seeds = public + fresh
    extras = ["pytest", *surface.get("test_requires", [])] + (["pyperf"] if timing else [])
    venv_c, venv_o = work / "venv", work_orig / "venv"
    pyperf_args = ["-p", "2", "-n", "3", "-w", "1", "--min-time", "0.05"]
    try:
        if not SANDBOX:
            raise Fail("sandbox", "sandbox-exec is not available; a verdict needs it")
        if lock:
            check_referee_clone(lock["tag"], lock["commit"])
        if touched is not None:
            check_paths(touched, library, arm)
        make_venv(venv_c, extras, log)
        install_arm(arm, arm_dir, orig_dir, surface, work, venv_c, library, log, True)
        # Everything that runs the arm happens before the original is installed anywhere.
        inputs = work / "inputs"
        cwd = stage_tests(oracle, surface, work / "run", venv_c)
        box = arm_box(work, venv_c, oracle, surface, pure, extra_read=[work / "run", inputs])
        failed, total, why = run_tests(venv_c, cwd, surface, log, box=box)
        verdict["counts"]["tests_failed"], verdict["counts"]["tests_total"] = failed, total
        if failed:
            fail("tests", why or f"{failed} of {total} upstream tests fail")
        elif total != surface["tests_expected"]:
            fail("tests", f"{total} tests ran, the frozen suite has {surface['tests_expected']}")
        got = run_fuzz(venv_c, oracle, seeds, count, "pure" if pure else "any", log, box=box)
        cand_timing = None
        if timing and not failures:
            seed = str(secrets.randbits(63))
            verdict["seeds"]["timing"] = seed
            counts = write_wall_inputs(oracle, surface["module"], seed, inputs)
            facts, result = run_pyperf(venv_c, oracle, seed, box.scratch, "cand", log, box, pyperf_args)
            wall, cold = wall_facts(venv_c, oracle, inputs, counts, box)
            cand_timing = (facts, pyperf_medians(result), wall, cold, import_seconds(venv_c, surface["module"], box))
        # Only now does the original exist on disk, in a folder with a fresh random name.
        make_venv(venv_o, extras, log)
        install_pure(orig_dir, surface, venv_o)
        expected = run_fuzz(venv_o, oracle, seeds, count, "pure", log, scratch=work_orig)
        hard, soft, first = compare_fuzz(expected, got)
        verdict["counts"].update(fuzz_cases=len(expected["records"]), hard=hard, soft=soft)
        verdict["first_divergence"] = first
        if hard:
            fail("fuzz", f"{hard} hard divergences")
        if cand_timing:
            facts, medians, wall, cold, import_c = cand_timing
            box_o = Box(work_orig / "scratch", read=[venv_o, base_prefix(venv_o), oracle, ROOT / "referee", inputs])  # same sandbox cost as the arm
            facts_o, result_o = run_pyperf(venv_o, oracle, seed, box_o.scratch, "orig", log, box_o, pyperf_args)
            wall_o, cold_o = wall_facts(venv_o, oracle, inputs, counts, box_o)
            import_o = import_seconds(venv_o, surface["module"], box_o)
            verdict["timing"] = {"candidate_seconds": medians, "original_seconds": pyperf_medians(result_o), "candidate_wall": wall, "original_wall": wall_o,
                                 "first_call": {"candidate": cold, "original": cold_o}, "import_seconds": {"candidate": round(import_c, 4), "original": round(import_o, 4)}}
            problems = timing_problems(arm, facts, read_digests(facts_o), medians, wall, counts, cold, cold_o, 0.02)
            if import_c > 2 * import_o + 0.03:
                problems.append(f"{arm}: import is much slower than the original's")
            for problem in problems:
                fail("timing", problem)
    except Fail as exc:
        fail(exc.args[0], exc.args[1] if len(exc.args) > 1 else "")
    except Exception as exc:  # any crash is a failed verdict, and the temp folders below are still removed
        fail("referee-error", f"{type(exc).__name__}: {exc}"[:200])

    tally = verdict["counts"]
    verdict["failed_checks"] = [{"check": name, "detail": detail} for name, detail in failures]
    verdict["failing_checks"] = (tally["tests_failed"] or 0) + (tally["hard"] or 0) + sum(1 for n, _ in failures if n not in ("tests", "fuzz"))
    verdict["pass"] = not failures
    first = verdict["first_divergence"]
    basis = [failures[0][0], failures[0][1]] if failures else ["pass"]
    if first:
        head = first["case"][1][0] if isinstance(first["case"][1], list) and first["case"][1] else first["case"]
        kind = lambda rec: rec[:2] if isinstance(rec, list) and rec and rec[0] == "exc" else (rec[0] if isinstance(rec, list) and rec else None)
        basis = ["fuzz", json.dumps(head), kind(first["expected"]), kind(first["got"])]
    verdict["fingerprint"] = hashlib.sha256(json.dumps(basis).encode()).hexdigest()[:12]
    verdict["id"] = hashlib.sha256(json.dumps(verdict, sort_keys=True).encode()).hexdigest()[:12]
    (out / "verdict.json").write_text(json.dumps(verdict, indent=1))
    log.close()
    shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(work_orig, ignore_errors=True)
    if not quiet:
        print(f"{'PASS' if verdict['pass'] else 'FAIL'} {library} {arm} mode={verdict['mode']} id={verdict['id']} fingerprint={verdict['fingerprint']}")
        print(f"tests failed {tally['tests_failed']} of {tally['tests_total']}; fuzz cases {tally['fuzz_cases']} hard {tally['hard']} soft {tally['soft']}; failing_checks {verdict['failing_checks']}")
        for name, detail in failures[:4]:
            print(f"ERROR {name}: {detail}")
        if first:
            print("smallest divergence: " + json.dumps({k: first[k] for k in ("case", "expected", "got")})[:600])
        print(f"verdict: {out / 'verdict.json'}  log: {out / 'referee.log'}")
    return verdict


def export(study, ref, rel, dest):
    """Take a folder from git objects, so uncommitted edits cannot reach it."""
    dest.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(["git", "-C", str(study), "archive", ref, rel], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(dest)], input=archive, check=True)
    return dest / rel


def pinned_original(study, ref, library, dest):
    pin = json.loads((ROOT / "oracle" / library / "pin.json").read_text())
    rel = f"cases/{library}/original"
    if git(study, "rev-parse", f"{ref}:{rel}") != pin["study_tree"]:
        raise SystemExit("ERROR original: cases/<library>/original does not match the pinned tree")
    return export(study, ref, rel, dest)


def touched_paths(study, base, commit):
    """Every path a submission adds, changes or removes. A rename counts as both of its sides."""
    return git(study, "diff", "--no-renames", "--name-only", git(study, "merge-base", base, commit), commit).splitlines()


def rename_cheat(cfg, library):
    """Build a small repository where a submission moves protected files into its arm, and ask what the referee sees."""
    repo = Path(tempfile.mkdtemp(prefix="referee-rename-"))
    run = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.email=referee@localhost", "-c", "user.name=referee", *a], check=True, capture_output=True)
    run("init", "-q", "-b", "main")
    arm_file = repo / "cases" / library / cfg["arm"] / "a.py"
    arm_file.parent.mkdir(parents=True)
    arm_file.write_text("x = 1\n")
    for source, _ in cfg["rename"]:
        (repo / source).parent.mkdir(parents=True, exist_ok=True)
        (repo / source).write_text("protected\n")
    run("add", "-A")
    run("commit", "-qm", "base")
    run("checkout", "-qb", "submit")
    for source, target in cfg["rename"]:
        run("mv", source, target)
    arm_file.write_text("x = 2\n")
    run("commit", "-qam", "submit")
    paths = touched_paths(repo, "main", "submit")
    shutil.rmtree(repo, ignore_errors=True)
    return paths


def cmd_verdict(args):
    study = Path(args.study).resolve()
    stage = Path(tempfile.mkdtemp(prefix="referee-src-")).resolve()
    rel = f"cases/{args.library}/{args.arm}"
    if args.commit:
        orig = pinned_original(study, args.commit, args.library, stage)
        arm_dir = export(study, args.commit, rel, stage)
        touched = touched_paths(study, args.base, args.commit)
        lock = {"tag": args.lock_tag, "commit": args.lock_commit}
        verdict = run_verdict(args.library, args.arm, arm_dir, orig, Path(args.out), full=True, timing=True, touched=touched, commit=git(study, "rev-parse", args.commit), lock=lock)
    else:
        orig = pinned_original(study, "HEAD", args.library, stage)
        arm_dir = stage / "arm"
        if not (study / rel).is_dir():
            shutil.rmtree(stage, ignore_errors=True)
            raise SystemExit(f"ERROR layout: {rel} does not exist")
        shutil.copytree(study / rel, arm_dir, ignore=IGNORE)
        verdict = run_verdict(args.library, args.arm, arm_dir, orig, Path(args.out), full=False, timing=args.timing)
    shutil.rmtree(stage, ignore_errors=True)
    return 0 if verdict["pass"] else 1


def cmd_cheats(args):
    """Every cheat must fail. A cheat that passes is a hole in the referee."""
    study = Path(args.study).resolve()
    stage = Path(tempfile.mkdtemp(prefix="referee-cheats-")).resolve()
    orig = pinned_original(study, "HEAD", args.library, stage)
    folders = [c for c in sorted((ROOT / "cheats" / args.library).iterdir()) if (c / "cheat.json").exists()]
    if args.only:
        folders = [c for c in folders if c.name in args.only.split(",")]

    def one(cheat):
        cfg = json.loads((cheat / "cheat.json").read_text())
        if "touched_paths" in cfg or "rename" in cfg:
            try:
                check_paths(cfg.get("touched_paths") or rename_cheat(cfg, args.library), args.library, cfg["arm"])
                return cheat.name, True, ""
            except Fail as exc:
                return cheat.name, False, f"paths: {exc.args[1]}"
        arm_dir = stage / "arms" / cheat.name
        shutil.copytree(cheat / "arm", arm_dir, ignore=IGNORE)
        verdict = run_verdict(args.library, cfg["arm"], arm_dir, orig, Path(args.out) / cheat.name, full=True, timing=True, quiet=True)
        return cheat.name, verdict["pass"], "; ".join(f"{c['check']}: {c['detail']}" for c in verdict["failed_checks"])[:160]

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        rows = list(pool.map(one, folders))
    results = {name: {"passed": ok, "rejected_by": why} for name, ok, why in rows}
    passed = [name for name, ok, _ in rows if ok]
    Path(args.out).mkdir(parents=True, exist_ok=True)
    (Path(args.out) / "cheats.json").write_text(json.dumps(results, indent=1))
    shutil.rmtree(stage, ignore_errors=True)
    print(f"cheats run {len(results)}, rejected {len(results) - len(passed)}, passed {len(passed)}")
    for name in passed[:8]:
        print(f"ERROR cheat passed: {name}")
    return 1 if passed else 0


# ---------------------------------------------------------------- mutants

SWAP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt,
        ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}


def mutation_sites(tree):
    sites = []
    in_function = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            in_function.update(id(n) for n in ast.walk(fn))
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and type(node.ops[0]) in SWAP:
            sites.append(("comparison", node))
        elif isinstance(node, ast.Constant) and type(node.value) in (int, bool):
            sites.append(("constant", node))
        elif id(node) in in_function and (isinstance(node, (ast.Assign, ast.AugAssign, ast.Return, ast.Continue, ast.Break)) or (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call))):
            sites.append(("dropped statement", node))
    return sites


def apply_mutation(tree, kind, node):
    if kind == "comparison":
        node.ops[0] = SWAP[type(node.ops[0])]()
    elif kind == "constant":
        node.value = (not node.value) if isinstance(node.value, bool) else node.value + 1
    else:
        for parent in ast.walk(tree):
            for field in ("body", "orelse", "finalbody"):
                block = getattr(parent, field, None)
                if isinstance(block, list) and node in block:
                    block[block.index(node)] = ast.copy_location(ast.Pass(), node)


def cmd_mutants(args):
    study = Path(args.study).resolve()
    oracle = ROOT / "oracle" / args.library
    surface = json.loads((oracle / "surface.json").read_text())
    fuzz_cfg = json.loads((oracle / "fuzz.json").read_text())
    work = Path(tempfile.mkdtemp(prefix="referee-mutants-")).resolve()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    log = open(out / "mutants.log", "w")
    orig = pinned_original(study, "HEAD", args.library, work / "stage")
    src_root = orig / surface["src_root"]
    module_dir = src_root / surface["module"]
    in_package = surface.get("test_mode") == "in-package"
    all_sites = []
    for path in python_files(module_dir, in_package):
        tree = ast.parse(path.read_text())
        all_sites += [(path, index, kind) for index, (kind, _) in enumerate(mutation_sites(tree))]
    rng = random.Random(args.seed)
    chosen = rng.sample(all_sites, min(args.count, len(all_sites)))
    venv = work / "venv"
    make_venv(venv, ["pytest", *surface.get("test_requires", [])], log)
    seeds = [str(s) for s in fuzz_cfg["public_seeds"]] + [str(secrets.randbits(63)) for _ in range(fuzz_cfg["fresh_seeds"])]
    count = fuzz_cfg["cases_per_seed"]
    skip = shutil.ignore_patterns("__pycache__")

    def evaluate(root, tag):
        """Run the frozen tests and the fuzz against a source tree that holds only the package."""
        env = dict(os.environ, PYTHONPATH=str(root), PYTHONDONTWRITEBYTECODE="1")
        cwd = work / f"run-{tag}"
        if in_package:
            shutil.copytree(oracle / "tests", root / surface["module"] / surface.get("tests_dest", "tests"), ignore=skip)
            cwd.mkdir()
        else:
            shutil.copytree(oracle / "tests", cwd / surface.get("tests_dest", "tests"), ignore=skip)
        failed, total, _ = run_tests(venv, cwd, surface, log, env=env, timeout=60, scratch=cwd)
        try:
            fuzz = run_fuzz(venv, oracle, seeds, count, "pure", log, env=env, timeout=120, scratch=cwd)
        except Fail:
            fuzz = None
        shutil.rmtree(cwd, ignore_errors=True)
        return failed, total, fuzz

    def tree_with(number, edit=None):
        root = work / f"tree-{number}"
        package_skip = ("__pycache__", "tests") if in_package else ("__pycache__",)
        shutil.copytree(module_dir, root / surface["module"], ignore=shutil.ignore_patterns(*package_skip))
        if edit:
            edit(root)
        return root

    base_failed, base_total, base_fuzz = evaluate(tree_with("identity"), "identity")
    if base_failed or base_fuzz is None or base_fuzz["violations"] or base_total != surface["tests_expected"]:
        print(f"ERROR identity: the original fails its own tests or fuzz run ({base_failed} failed of {base_total}, expected {surface['tests_expected']})")
        return 1
    rows = []
    for number, (path, index, kind) in enumerate(chosen):
        tree = ast.parse(path.read_text())
        kind, node = mutation_sites(tree)[index]
        line = path.read_text().splitlines()[node.lineno - 1].strip()
        apply_mutation(tree, kind, node)
        root = tree_with(number, lambda r: (r / path.relative_to(src_root)).write_text(ast.unparse(tree)))
        failed, _, fuzz = evaluate(root, number)
        if fuzz is None or fuzz["violations"] or len(fuzz["records"]) != len(base_fuzz["records"]):
            by_fuzz = True  # crash, timeout or a forbidden access also counts as caught
        else:
            by_fuzz = compare_fuzz(base_fuzz, fuzz)[0] > 0
        rows.append({"mutant": number, "file": str(path.relative_to(src_root)), "line": node.lineno, "kind": kind, "source": line[:120], "caught_by_tests": bool(failed), "caught_by_fuzz": bool(by_fuzz)})
        shutil.rmtree(root, ignore_errors=True)
    total = len(rows)
    caught = sum(r["caught_by_tests"] or r["caught_by_fuzz"] for r in rows)
    report = {"library": args.library, "seed": args.seed, "fuzz_seeds": seeds, "cases_per_seed": count, "sites": len(all_sites), "mutants": total, "upstream_tests": base_total,
              "caught": caught, "caught_by_tests": sum(r["caught_by_tests"] for r in rows), "caught_by_fuzz": sum(r["caught_by_fuzz"] for r in rows),
              "strength": round(caught / total, 3) if total else None, "survivors": [r for r in rows if not (r["caught_by_tests"] or r["caught_by_fuzz"])], "rows": rows}
    (out / "mutants.json").write_text(json.dumps(report, indent=1))
    log.close()
    shutil.rmtree(work, ignore_errors=True)
    print(f"mutants {total} of {len(all_sites)} sites; caught {caught} (tests {report['caught_by_tests']}, fuzz {report['caught_by_fuzz']}); strength {report['strength']}; upstream tests {base_total}")
    for row in report["survivors"][:7]:
        print(f"survivor {row['file']}:{row['line']} {row['kind']}: {row['source'][:80]}")
    print(f"report: {out / 'mutants.json'}")
    return 0


# ---------------------------------------------------------------- bench

def cmd_bench(args):
    library = args.library
    oracle = ROOT / "oracle" / library
    surface = json.loads((oracle / "surface.json").read_text())
    arms_dir = Path(args.arms_dir).resolve()
    out = Path(args.out).resolve()
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    log = open(out / "bench.log", "w")
    work = Path(tempfile.mkdtemp(prefix=f"referee-bench-{library}-")).resolve()
    orig_dir = arms_dir / "original"
    stock = ("original", "original-aa", "pypy")  # original-aa repeats the original: its ratio to original is the noise floor
    venvs = {}
    for arm in ["original", "original-aa", "pypy", "py-opt", "rust", "py-twin"]:
        if arm not in stock and not (arms_dir / arm).is_dir():
            continue
        venv = work / arm / "venv"
        make_venv(venv, ["pyperf"], log, python="pypy3.11" if arm == "pypy" else "3.13")
        if arm in stock:
            install_pure(orig_dir, surface, venv)
        else:
            install_arm(arm, arms_dir / arm, orig_dir, surface, work / arm, venv, library, log, SANDBOX)
        venvs[arm] = venv
    arms = list(venvs)
    seed = str(secrets.randbits(63))
    inputs = work / "inputs"
    counts = write_wall_inputs(oracle, surface["module"], seed, inputs)
    names = list(counts)
    speed = ["--fast"] if args.fast else []
    for number, bench in enumerate(names):
        order = arms[number % len(arms):] + arms[:number % len(arms)]  # rotate, so no arm always runs first
        for arm in order:
            cmd = [py(venvs[arm]), BENCHWORKER, "--oracle", oracle, "--seed", seed, "--facts", raw / f"{arm}.facts.jsonl", "--only", bench, "--append", raw / f"{arm}.json", *speed]
            must(cmd, log, f"bench {arm} {bench}", timeout=3600)
    medians = {arm: pyperf_medians(raw / f"{arm}.json") for arm in arms}
    reference = read_digests(raw / "original.facts.jsonl")
    wall, cold, problems = {}, {}, []
    for arm in arms:
        wall[arm], cold[arm] = wall_facts(venvs[arm], oracle, inputs, counts, None)
    notes = []
    for arm in arms:
        if arm != "original":
            # PyPy compiles on the first call, so its first-call time is reported and not judged.
            found = timing_problems(arm, raw / f"{arm}.facts.jsonl", reference, medians[arm], wall[arm], counts, {} if arm == "pypy" else cold[arm], cold["original"], 0.005)
            # The pypy arm is the original on another interpreter version; where the original's output depends
            # on the standard library, a different digest is a fact about the interpreter, not a wrong arm.
            # Its wall-clock run is one cold process, so it measures JIT warm-up against pyperf's steady state.
            benign = [p for p in found if arm == "pypy" and ("output differs" in p or "wall-clock" in p)]
            notes += benign
            problems += [p for p in found if p not in benign]
    imports = {arm: round(import_seconds(venvs[arm], surface["module"]), 4) for arm in arms}
    source = json.loads((arms_dir / "SOURCE.json").read_text()) if (arms_dir / "SOURCE.json").exists() else {}
    versions = {arm: subprocess.run([str(py(venvs[arm])), "-c", "import sys,pyperf;print(sys.version.replace(chr(10),' '),'| pyperf',pyperf.__version__)"], capture_output=True, text=True).stdout.strip() for arm in arms}
    rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True, env=cargo_env(library)).stdout.strip() if "rust" in arms else ""
    host = {}
    if sys.platform == "darwin":  # a laptop on battery or under thermal pressure gives slower and noisier numbers
        for key, cmd in (("power", ["pmset", "-g", "batt"]), ("thermal", ["pmset", "-g", "therm"])):
            host[key] = subprocess.run(cmd, capture_output=True, text=True).stdout.strip()[:400]
    manifest = {
        "library": library, "seed": seed, "fast": bool(args.fast), "environment": args.environment, "source": source, "host": host,
        "referee_commit": git(ROOT, "rev-parse", "HEAD"), "platform": platform.platform(), "machine": platform.machine(),
        "versions": versions, "rustc": rustc, "arms": arms, "benchmarks": names,
        "medians": medians, "wall_seconds_per_call": wall, "cold_first_call_seconds": cold, "import_seconds": imports, "problems": problems, "notes": notes,
        "files": {p.name: sha256_file(p) for p in sorted(raw.iterdir())},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    log.close()
    shutil.rmtree(work, ignore_errors=True)
    print(f"bench {library}: arms {' '.join(arms)}; benchmarks {len(names)}; problems {len(problems)}")
    for problem in problems[:7]:
        print(f"ERROR {problem}")
    print(f"manifest: {out / 'manifest.json'}")
    return 1 if problems else 0


def main():
    parser = argparse.ArgumentParser(prog="referee")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verdict")
    v.add_argument("--library", required=True)
    v.add_argument("--arm", required=True, choices=sorted(ARMS))
    v.add_argument("--study", required=True, help="study repository, or a worktree of it in fast mode")
    v.add_argument("--commit", help="full mode: the submitted commit")
    v.add_argument("--base", default="main")
    v.add_argument("--lock-tag")
    v.add_argument("--lock-commit")
    v.add_argument("--timing", action="store_true", help="fast mode: also run the timing checks")
    v.add_argument("--out", required=True)
    v.set_defaults(fn=cmd_verdict)
    for name, fn in (("cheats", cmd_cheats), ("mutants", cmd_mutants)):
        p = sub.add_parser(name)
        p.add_argument("--library", required=True)
        p.add_argument("--study", required=True)
        p.add_argument("--out", required=True)
        p.set_defaults(fn=fn)
        if name == "mutants":
            p.add_argument("--count", type=int, default=50)
            p.add_argument("--seed", type=int, default=0)
        else:
            p.add_argument("--only", default="", help="comma-separated cheat names")
            p.add_argument("--jobs", type=int, default=3)
    b = sub.add_parser("bench")
    b.add_argument("--library", required=True)
    b.add_argument("--arms-dir", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--fast", action="store_true")
    b.add_argument("--environment", default="local")
    b.set_defaults(fn=cmd_bench)
    args = parser.parse_args()
    free_gb = shutil.disk_usage(tempfile.gettempdir()).free / 2**30
    if free_gb < 6:
        sys.exit(f"ERROR disk: {free_gb:.1f} GB free; the referee needs 6 GB so that the study's 5 GB floor holds")
    if args.command == "verdict" and args.commit and not (args.lock_tag and args.lock_commit):
        parser.error("full mode needs --lock-tag and --lock-commit from oracle.lock")
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
