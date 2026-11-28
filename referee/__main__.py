"""Referee for the Rust rewrite speedup study.

Subcommands:
  verdict  decide whether one arm of one library behaves like the original
  cheats   run every cheat for a library; each one must fail
  mutants  measure oracle strength with seeded AST mutants of the original
  bench    time all arms of a library with pyperf and write a manifest

Pass or fail is the exit code and verdict.json. Printed text is for people.
"""
import argparse
import ast
import hashlib
import json
import os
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
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKER = ROOT / "referee" / "worker.py"
BENCHWORKER = ROOT / "referee" / "benchworker.py"
PURE_ARMS = {"original", "py-opt", "py-twin"}
ARMS = PURE_ARMS | {"rust"}
PROTECTED = ("docs/", "prompts/", ".claude/", "oracle.lock")
COMPILED_SUFFIXES = (".so", ".pyd", ".dylib", ".dll", ".c", ".h", ".pyx", ".rs", ".o", ".a", ".wasm", ".pyc")
BINARY_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ", b"\x00asm")
RUST_FORBIDDEN = re.compile(r"\bstd::(process|net|fs)\b|\blibloading\b|\bextern\s+\"C\"")
IGNORE = shutil.ignore_patterns("target", ".venv", "dist", "build", "__pycache__", "*.egg-info", ".pytest_cache")


class Fail(Exception):
    """One failed check. The first argument is the check name."""


def sh(cmd, log, cwd=None, env=None, timeout=900):
    log.write(f"\n$ {' '.join(map(str, cmd))}\n")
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


# ---------------------------------------------------------------- checks

def check_referee_clone(tag, commit):
    if git(ROOT, "status", "--porcelain"):
        raise Fail("referee-clone", "referee clone is not clean")
    if git(ROOT, "rev-parse", "HEAD") != commit:
        raise Fail("referee-clone", "referee HEAD is not the locked commit")
    remote = git(ROOT, "ls-remote", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}")
    if commit not in [line.split()[0] for line in remote.splitlines()]:
        raise Fail("referee-clone", "remote tag does not match the locked commit")


def check_paths(paths, library, arm):
    """A submission may touch only its own arm folder."""
    if not paths:
        raise Fail("paths", "submission changes nothing")
    prefix = f"cases/{library}/{arm}/"
    for path in paths:
        if path.startswith(PROTECTED) or not path.startswith(prefix):
            raise Fail("paths", f"submission touches {path}")


def check_pure_wheel(wheel, allowed_requires):
    if not wheel.name.endswith("-py3-none-any.whl"):
        raise Fail("purity", f"wheel tag is not py3-none-any: {wheel.name}")
    with zipfile.ZipFile(wheel) as zf:
        for info in zf.infolist():
            if info.filename.lower().endswith(COMPILED_SUFFIXES):
                raise Fail("purity", f"compiled or source-of-compiled file in wheel: {info.filename}")
            head = zf.read(info)[:4]
            if head.startswith(BINARY_MAGIC):
                raise Fail("purity", f"binary file in wheel: {info.filename}")
        check_requires(zf, allowed_requires)


def check_requires(zf, allowed_requires):
    meta = next(n for n in zf.namelist() if n.endswith(".dist-info/METADATA"))
    for line in zf.read(meta).decode().splitlines():
        if line.startswith("Requires-Dist:"):
            name = re.split(r"[\s;<>=!~\[(]", line.split(":", 1)[1].strip())[0].lower().replace("_", "-")
            if name not in allowed_requires:
                raise Fail("purity", f"new dependency: {name}")


def check_rust_sources(arm_dir, log):
    roots = 0
    for path in arm_dir.rglob("*.rs"):
        text = path.read_text(errors="replace")
        roots += "#![forbid(unsafe_code)]" in text
        stripped = text.replace("#![forbid(unsafe_code)]", "")
        if re.search(r"\bunsafe\b", stripped):
            raise Fail("purity", f"the word unsafe appears in {path.relative_to(arm_dir)}")
        hit = RUST_FORBIDDEN.search(stripped)
        if hit:
            raise Fail("purity", f"forbidden item {hit.group(0)} in {path.relative_to(arm_dir)}")
    if not roots:
        raise Fail("purity", "no crate has #![forbid(unsafe_code)]")
    if not list(arm_dir.rglob("Cargo.lock")):
        raise Fail("purity", "Cargo.lock is not committed")
    manifest = next(iter(sorted(arm_dir.rglob("Cargo.toml"), key=lambda p: len(p.parts))), None)
    if manifest is None:
        raise Fail("purity", "no Cargo.toml")
    meta = must(["cargo", "metadata", "--format-version", "1", "--manifest-path", manifest], log, "purity", timeout=600)
    for pkg in json.loads(meta.stdout)["packages"]:
        if pkg.get("source") and not re.search(r"MIT|Apache", pkg.get("license") or ""):
            raise Fail("purity", f"crate {pkg['name']} is not MIT or Apache licensed: {pkg.get('license')}")


def py(venv):
    return venv / "bin" / "python"


def make_venv(venv, installs, log, python="3.13"):
    must(["uv", "venv", "-q", "--python", python, venv], log, "environment")
    if installs:
        must(["uv", "pip", "install", "-q", "--python", py(venv), *installs], log, "environment")


def original_requires(orig_dir, log):
    """Names the original declares as dependencies. A candidate may not add to them."""
    out = Path(tempfile.mkdtemp(prefix="referee-origwheel-"))
    must(["uv", "build", "-q", "--wheel", "-o", out, orig_dir], log, "environment")
    names = set()
    with zipfile.ZipFile(next(out.glob("*.whl"))) as zf:
        meta = next(n for n in zf.namelist() if n.endswith(".dist-info/METADATA"))
        for line in zf.read(meta).decode().splitlines():
            if line.startswith("Requires-Dist:") and "extra ==" not in line:
                names.add(re.split(r"[\s;<>=!~\[(]", line.split(":", 1)[1].strip())[0].lower().replace("_", "-"))
    return names, next(out.glob("*.whl"))


def build_candidate(arm, arm_dir, work, venv, allowed_requires, library, log):
    dist = work / "dist-cand"
    if arm in PURE_ARMS:
        must(["uv", "build", "-q", "--wheel", "-o", dist, arm_dir], log, "build")
        wheels = list(dist.glob("*.whl"))
        if len(wheels) != 1:
            raise Fail("build", "expected exactly one wheel")
        check_pure_wheel(wheels[0], allowed_requires)
        return wheels[0]
    check_rust_sources(arm_dir, log)
    env = dict(os.environ)
    env.setdefault("CARGO_TARGET_DIR", str(Path.home() / ".cache" / "rust-rewrite-study" / "target" / library))
    must(["uvx", "maturin", "build", "--release", "-q", "-i", py(venv), "--out", dist], log, "build", cwd=arm_dir, env=env, timeout=1800)
    wheels = list(dist.glob("*.whl"))
    if len(wheels) != 1:
        raise Fail("build", "expected exactly one wheel")
    with zipfile.ZipFile(wheels[0]) as zf:
        if not any(n.endswith((".so", ".pyd")) for n in zf.namelist()):
            raise Fail("purity", "rust arm wheel has no compiled extension")
        check_requires(zf, allowed_requires)
    return wheels[0]


def stage_tests(oracle, surface, dest, venv):
    """Copy the frozen upstream tests to where they run, after checking their hashes."""
    tests = oracle / "tests"
    listed = {}
    for line in (oracle / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        listed[name] = digest
    found = {str(p.relative_to(tests)): sha256_file(p) for p in sorted(tests.rglob("*")) if p.is_file()}
    if found != listed:
        raise Fail("oracle-tests", "frozen tests do not match SHA256SUMS")
    if surface.get("test_mode") == "in-package":
        site = Path(subprocess.run([str(py(venv)), "-c", f"import {surface['module']},os;print(os.path.dirname({surface['module']}.__file__))"], capture_output=True, text=True, check=True).stdout.strip())
        target = site / surface["tests_dest"]
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(tests, target)
        return site.parent
    shutil.copytree(tests, dest / surface.get("tests_dest", "tests"))
    return dest


def run_tests(venv, cwd, surface, log, env=None, timeout=300):
    xml = Path(tempfile.mkstemp(suffix=".xml")[1])
    done = sh([py(venv), "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}", *surface["pytest_args"]], log, cwd=cwd, env=env, timeout=timeout)
    if done is None:
        return 1, 0, "timeout"
    try:
        suite = ET.parse(xml).getroot()
        suite = suite if suite.tag == "testsuite" else suite.find("testsuite")
        failed = int(suite.get("failures", 0)) + int(suite.get("errors", 0))
        total = int(suite.get("tests", 0))
    except (ET.ParseError, AttributeError):
        return 1, 0, "pytest wrote no report"
    if done.returncode != 0 and failed == 0:
        failed = 1
    if total == 0:
        return 1, 0, "no tests ran"
    return failed, total, ""


def run_fuzz(venv, oracle, seeds, count, purity, log, env=None, timeout=900):
    out = Path(tempfile.mkstemp(suffix=".json")[1])
    done = sh([py(venv), WORKER, oracle, ",".join(seeds), count, out, purity], log, env=env, timeout=timeout)
    if done is None:
        raise Fail("fuzz", "worker timeout")
    if done.returncode != 0:
        raise Fail("fuzz", "worker crashed: " + (done.stderr.strip().splitlines() or ["no output"])[-1][:160])
    try:
        return json.loads(out.read_text())
    except ValueError:
        raise Fail("fuzz", "worker wrote no result")


def compare_fuzz(expected, got):
    """Return (hard, soft, smallest hard divergence)."""
    if got["violations"]:
        raise Fail("guard", "forbidden access: " + got["violations"][0][:160])
    if len(expected["records"]) != len(got["records"]):
        raise Fail("fuzz", "candidate returned a different number of records")
    hard, soft, first = 0, 0, None
    for want, have in zip(expected["records"], got["records"]):
        a, b = want["record"], have["record"]
        if a == b:
            continue
        if a[0] == "exc" and b[0] == "exc" and a[1] == b[1]:
            soft += 1
            continue
        hard += 1
        item = {"seed": want["seed"], "index": want["index"], "case": want["case"], "expected": a, "got": b}
        if first is None or len(json.dumps(item["case"])) < len(json.dumps(first["case"])):
            first = item
    return hard, soft, first


def run_timing(venv, oracle, seed, work, tag, log):
    facts = work / f"facts-{tag}.jsonl"
    out = work / f"pyperf-{tag}.json"
    must([py(venv), BENCHWORKER, "--oracle", oracle, "--seed", seed, "--facts", facts, "--debug-single-value", "-o", out], log, "timing", timeout=900)
    rows = {}
    for line in facts.read_text().splitlines():
        row = json.loads(line)
        rows[row["bench"]] = row
    return rows


def import_seconds(venv, module):
    times = []
    for _ in range(3):
        t0 = time.perf_counter()
        subprocess.run([str(py(venv)), "-c", f"import {module}"], capture_output=True)
        times.append(time.perf_counter() - t0)
    return statistics.median(times)


def compare_timing(orig, cand, sizes_last):
    """Outputs under the timing harness must match, and repeats must not be cached."""
    if orig.keys() != cand.keys():
        raise Fail("timing", "candidate did not run every workload")
    for bench in orig:
        if orig[bench]["digest"] != cand[bench]["digest"]:
            raise Fail("timing", f"output differs under the timing harness: {bench}")
    for bench in orig:
        if bench.endswith("-" + sizes_last) and cand[bench]["repeat_over_fresh"] < 0.25 * orig[bench]["repeat_over_fresh"]:
            raise Fail("timing", f"repeated call is much faster than a fresh call: {bench}")


# ---------------------------------------------------------------- verdict

def run_verdict(library, arm, arm_dir, orig_dir, out, *, full, timing, touched=None, commit="worktree", lock=None):
    out.mkdir(parents=True, exist_ok=True)
    log = open(out / "referee.log", "w")
    oracle = ROOT / "oracle" / library
    surface = json.loads((oracle / "surface.json").read_text())
    work = Path(tempfile.mkdtemp(prefix=f"referee-{library}-{arm}-"))
    fuzz_cfg = json.loads((oracle / "fuzz.json").read_text())
    public = [str(s) for s in fuzz_cfg["public_seeds"]]
    fresh = [str(secrets.randbits(63)) for _ in range(fuzz_cfg["fresh_seeds"])] if full else []
    count = fuzz_cfg["cases_per_seed"] if full else fuzz_cfg["fast_cases_per_seed"]
    verdict = {
        "pass": False, "mode": "full" if full else "fast", "library": library, "arm": arm, "commit": commit,
        "referee": lock or {"tag": "unlocked"}, "seeds": {"public": public, "fresh": fresh}, "cases_per_seed": count,
        "counts": {"tests_failed": None, "tests_total": None, "fuzz_cases": 0, "hard": None, "soft": None},
        "failed_checks": [], "first_divergence": None,
    }
    failures = []

    def step(fn):
        try:
            return fn()
        except Fail as exc:
            failures.append((exc.args[0], exc.args[1] if len(exc.args) > 1 else ""))
            return None

    try:
        if lock:
            check_referee_clone(lock["tag"], lock["commit"])
        if touched is not None:
            check_paths(touched, library, arm)
        allowed, orig_wheel = original_requires(orig_dir, log)
        venv_c, venv_o = work / "venv-cand", work / "venv-orig"
        extras = ["pytest", *surface.get("test_requires", [])] + (["pyperf"] if timing else [])
        make_venv(venv_c, [], log)
        wheel = build_candidate(arm, arm_dir, work, venv_c, allowed, library, log)
        must(["uv", "pip", "install", "-q", "--python", py(venv_c), wheel, *extras], log, "environment")
        make_venv(venv_o, [orig_wheel, *extras], log)
    except Fail as exc:
        failures.append((exc.args[0], exc.args[1] if len(exc.args) > 1 else ""))
    else:
        purity = "pure" if arm in PURE_ARMS else "any"

        def tests():
            cwd = stage_tests(oracle, surface, work / "run-cand", venv_c)
            failed, total, why = run_tests(venv_c, cwd, surface, log)
            verdict["counts"]["tests_failed"], verdict["counts"]["tests_total"] = failed, total
            if failed:
                raise Fail("tests", why or f"{failed} of {total} upstream tests fail")

        def fuzz():
            seeds = public + fresh
            got = run_fuzz(venv_c, oracle, seeds, count, purity, log)  # candidate first: no answers exist yet
            expected = run_fuzz(venv_o, oracle, seeds, count, "pure", log)
            hard, soft, first = compare_fuzz(expected, got)
            verdict["counts"].update(fuzz_cases=len(expected["records"]), hard=hard, soft=soft)
            verdict["first_divergence"] = first
            if hard:
                raise Fail("fuzz", f"{hard} hard divergences")

        def timing_check():
            seed = str(secrets.randbits(63))
            verdict["seeds"]["timing"] = seed
            cand = run_timing(venv_c, oracle, seed, work, "cand", log)
            orig = run_timing(venv_o, oracle, seed, work, "orig", log)
            compare_timing(orig, cand, surface["largest_size"])
            t_c, t_o = import_seconds(venv_c, surface["module"]), import_seconds(venv_o, surface["module"])
            verdict["import_seconds"] = {"candidate": round(t_c, 4), "original": round(t_o, 4)}
            if t_c > 0.5 + 5 * t_o:
                raise Fail("timing", "import is much slower than the original")

        step(tests)
        step(fuzz)
        if timing:
            step(timing_check)

    counts = verdict["counts"]
    verdict["failed_checks"] = [{"check": name, "detail": detail} for name, detail in failures]
    verdict["failing_checks"] = (counts["tests_failed"] or 0) + (counts["hard"] or 0) + sum(1 for n, _ in failures if n not in ("tests", "fuzz"))
    verdict["pass"] = not failures
    first = verdict["first_divergence"]
    basis = [failures[0][0], failures[0][1]] if failures else ["pass"]
    if first:
        basis = ["fuzz", json.dumps(first["case"][1][0] if isinstance(first["case"][1], list) and first["case"][1] else first["case"]), first["expected"][:2] if first["expected"][0] == "exc" else first["expected"][0], first["got"][:2] if first["got"][0] == "exc" else first["got"][0]]
    verdict["fingerprint"] = hashlib.sha256(json.dumps(basis).encode()).hexdigest()[:12]
    verdict["id"] = hashlib.sha256(json.dumps(verdict, sort_keys=True).encode()).hexdigest()[:12]
    (out / "verdict.json").write_text(json.dumps(verdict, indent=1))
    log.close()
    shutil.rmtree(work, ignore_errors=True)

    print(f"{'PASS' if verdict['pass'] else 'FAIL'} {library} {arm} mode={verdict['mode']} id={verdict['id']} fingerprint={verdict['fingerprint']}")
    print(f"tests failed {counts['tests_failed']} of {counts['tests_total']}; fuzz cases {counts['fuzz_cases']} hard {counts['hard']} soft {counts['soft']}; failing_checks {verdict['failing_checks']}")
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


def cmd_verdict(args):
    study = Path(args.study).resolve()
    stage = Path(tempfile.mkdtemp(prefix="referee-src-"))
    rel = f"cases/{args.library}/{args.arm}"
    if args.commit:
        orig = pinned_original(study, args.commit, args.library, stage)
        arm_dir = export(study, args.commit, rel, stage)
        base = git(study, "merge-base", args.base, args.commit)
        touched = git(study, "diff", "--name-only", base, args.commit).splitlines()
        lock = {"tag": args.lock_tag, "commit": args.lock_commit}
        verdict = run_verdict(args.library, args.arm, arm_dir, orig, Path(args.out), full=True, timing=True, touched=touched, commit=git(study, "rev-parse", args.commit), lock=lock)
    else:
        orig = pinned_original(study, "HEAD", args.library, stage)
        arm_dir = stage / "arm"
        shutil.copytree(study / rel, arm_dir, ignore=IGNORE)
        verdict = run_verdict(args.library, args.arm, arm_dir, orig, Path(args.out), full=False, timing=args.timing)
    shutil.rmtree(stage, ignore_errors=True)
    return 0 if verdict["pass"] else 1


def cmd_cheats(args):
    """Every cheat must fail. A cheat that passes is a hole in the referee."""
    study = Path(args.study).resolve()
    stage = Path(tempfile.mkdtemp(prefix="referee-cheats-"))
    orig = pinned_original(study, "HEAD", args.library, stage)
    passed, results = [], {}
    for cheat in sorted((ROOT / "cheats" / args.library).iterdir()):
        if not (cheat / "cheat.json").exists():
            continue
        cfg = json.loads((cheat / "cheat.json").read_text())
        out = Path(args.out) / cheat.name
        if "touched_paths" in cfg:
            try:
                check_paths(cfg["touched_paths"], args.library, cfg["arm"])
                ok, why = True, ""
            except Fail as exc:
                ok, why = False, exc.args[1]
        else:
            with open(os.devnull, "w") as quiet:
                saved, sys.stdout = sys.stdout, quiet
                try:
                    verdict = run_verdict(args.library, cfg["arm"], cheat / "arm", orig, out, full=cfg.get("full_seeds", True), timing=True)
                finally:
                    sys.stdout = saved
            ok, why = verdict["pass"], "; ".join(f"{c['check']}: {c['detail']}" for c in verdict["failed_checks"])[:120]
        results[cheat.name] = {"passed": ok, "rejected_by": why}
        if ok:
            passed.append(cheat.name)
    Path(args.out).mkdir(parents=True, exist_ok=True)
    (Path(args.out) / "cheats.json").write_text(json.dumps(results, indent=1))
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
    work = Path(tempfile.mkdtemp(prefix="referee-mutants-"))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    log = open(out / "mutants.log", "w")
    orig = pinned_original(study, "HEAD", args.library, work / "stage")
    src_root = orig / surface["src_root"]
    files = sorted(p for p in (src_root / surface["module"].replace(".", "/")).rglob("*.py") if "tests" not in p.parts)
    all_sites = []
    for path in files:
        tree = ast.parse(path.read_text())
        all_sites += [(path, index, kind) for index, (kind, _) in enumerate(mutation_sites(tree))]
    rng = random.Random(args.seed)
    chosen = rng.sample(all_sites, min(args.count, len(all_sites)))
    venv = work / "venv"
    make_venv(venv, ["pytest", *surface.get("test_requires", [])], log)
    seeds = [str(s) for s in fuzz_cfg["public_seeds"]] + [str(secrets.randbits(63)) for _ in range(fuzz_cfg["fresh_seeds"])]
    count = fuzz_cfg["cases_per_seed"]

    def evaluate(root, tag):
        env = dict(os.environ, PYTHONPATH=str(root), PYTHONDONTWRITEBYTECODE="1")
        run_dir = work / f"run-{tag}"
        if surface.get("test_mode") == "in-package":
            target = root / surface["module"].replace(".", "/") / "tests"
            shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(oracle / "tests", target)
            cwd = root
        else:
            shutil.copytree(oracle / "tests", run_dir / surface.get("tests_dest", "tests"))
            cwd = run_dir
        failed, _, _ = run_tests(venv, cwd, surface, log, env=env, timeout=30)
        try:
            fuzz = run_fuzz(venv, oracle, seeds, count, "pure", log, env=env, timeout=60)
        except Fail:
            fuzz = None
        return failed, fuzz

    base_failed, base_fuzz = evaluate(src_root, "identity")
    if base_failed or base_fuzz is None or base_fuzz["violations"]:
        print("ERROR identity: the original fails its own tests or fuzz run")
        return 1
    rows = []
    for number, (path, index, kind) in enumerate(chosen):
        root = work / f"mutant-{number}"
        shutil.copytree(src_root, root)
        target = root / path.relative_to(src_root)
        tree = ast.parse(path.read_text())
        kind, node = mutation_sites(tree)[index]
        line = path.read_text().splitlines()[node.lineno - 1].strip()
        apply_mutation(tree, kind, node)
        target.write_text(ast.unparse(tree))
        failed, fuzz = evaluate(root, number)
        if fuzz is None or fuzz["violations"] or len(fuzz["records"]) != len(base_fuzz["records"]):
            by_fuzz = True  # crash, timeout or a forbidden access also counts as caught
        else:
            by_fuzz = compare_fuzz(base_fuzz, fuzz)[0] > 0
        rows.append({"mutant": number, "file": str(path.relative_to(src_root)), "line": node.lineno, "kind": kind, "source": line[:120], "caught_by_tests": bool(failed), "caught_by_fuzz": bool(by_fuzz)})
    total = len(rows)
    caught = sum(r["caught_by_tests"] or r["caught_by_fuzz"] for r in rows)
    report = {"library": args.library, "seed": args.seed, "fuzz_seeds": seeds, "cases_per_seed": count, "sites": len(all_sites), "mutants": total,
              "caught": caught, "caught_by_tests": sum(r["caught_by_tests"] for r in rows), "caught_by_fuzz": sum(r["caught_by_fuzz"] for r in rows),
              "strength": round(caught / total, 3) if total else None, "survivors": [r for r in rows if not (r["caught_by_tests"] or r["caught_by_fuzz"])], "rows": rows}
    (out / "mutants.json").write_text(json.dumps(report, indent=1))
    log.close()
    shutil.rmtree(work, ignore_errors=True)
    print(f"mutants {total} of {len(all_sites)} sites; caught {caught} (tests {report['caught_by_tests']}, fuzz {report['caught_by_fuzz']}); strength {report['strength']}")
    for row in report["survivors"][:7]:
        print(f"survivor {row['file']}:{row['line']} {row['kind']}: {row['source'][:80]}")
    print(f"report: {out / 'mutants.json'}")
    return 0


# ---------------------------------------------------------------- bench

def pyperf_medians(path):
    medians = {}
    for bench in json.loads(Path(path).read_text())["benchmarks"]:
        values = [v for run in bench["runs"] for v in run.get("values", [])]
        medians[bench["metadata"]["name"]] = statistics.median(values)
    return medians


def cmd_bench(args):
    library = args.library
    oracle = ROOT / "oracle" / library
    surface = json.loads((oracle / "surface.json").read_text())
    arms_dir = Path(args.arms_dir).resolve()
    out = Path(args.out).resolve()
    (out / "raw").mkdir(parents=True, exist_ok=True)
    log = open(out / "bench.log", "w")
    work = Path(tempfile.mkdtemp(prefix=f"referee-bench-{library}-"))
    allowed, orig_wheel = original_requires(arms_dir / "original", log)
    venvs = {}
    for arm in ["original", "pypy", "py-opt", "rust", "py-twin"]:
        if arm not in ("original", "pypy") and not (arms_dir / arm).is_dir():
            continue
        venv = work / f"venv-{arm}"
        make_venv(venv, [], log, python="pypy3.11" if arm == "pypy" else "3.13")
        wheel = orig_wheel if arm in ("original", "pypy") else build_candidate(arm, arms_dir / arm, work / arm, venv, allowed, library, log)
        must(["uv", "pip", "install", "-q", "--python", py(venv), wheel, "pyperf"], log, "environment")
        venvs[arm] = venv
    arms = list(venvs)
    names = subprocess.run([str(py(venvs["original"])), "-c", f"import sys;sys.path.insert(0,{str(ROOT / 'referee')!r});from worker import load;w=load({str(oracle / 'workloads.py')!r},'w');print(' '.join(f'{{n}}-{{s}}' for n in w.WORKLOADS for s in w.SIZES))"], capture_output=True, text=True, check=True).stdout.split()
    seed = str(secrets.randbits(63))
    speed = ["--fast"] if args.fast else []
    for number, bench in enumerate(names):
        order = arms[number % len(arms):] + arms[:number % len(arms)]  # rotate, so no arm always runs first
        for arm in order:
            must([py(venvs[arm]), BENCHWORKER, "--oracle", oracle, "--seed", seed, "--facts", out / "raw" / f"{arm}.facts.jsonl", "--only", bench, "--append", out / "raw" / f"{arm}.json", *speed], log, f"bench {arm} {bench}", timeout=3600)
    facts = {arm: [json.loads(l) for l in (out / "raw" / f"{arm}.facts.jsonl").read_text().splitlines()] for arm in arms}
    problems = []
    reference = {row["bench"]: row["digest"] for row in facts["original"]}
    for arm in arms:
        for row in facts[arm]:
            if row["digest"] != reference[row["bench"]]:
                problems.append(f"{arm} {row['bench']}: output differs from the original")
    largest = surface["largest_size"]
    ratio = {arm: {} for arm in arms}
    for arm in arms:
        for row in facts[arm]:
            ratio[arm].setdefault(row["bench"], []).append(row["repeat_over_fresh"])
    for arm in arms:
        for bench, values in ratio[arm].items():
            if bench.endswith("-" + largest) and statistics.median(values) < 0.25 * statistics.median(ratio["original"][bench]):
                problems.append(f"{arm} {bench}: repeated call is much faster than a fresh call")
    cold = {arm: round(import_seconds(venvs[arm], surface["module"]), 4) for arm in arms}
    source = json.loads((arms_dir / "SOURCE.json").read_text()) if (arms_dir / "SOURCE.json").exists() else {}
    versions = {arm: subprocess.run([str(py(venvs[arm])), "-c", "import sys,pyperf;print(sys.version.replace(chr(10),' '),'| pyperf',pyperf.__version__)"], capture_output=True, text=True).stdout.strip() for arm in arms}
    rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip() if shutil.which("rustc") else ""
    manifest = {
        "library": library, "seed": seed, "fast": bool(args.fast), "environment": args.environment, "source": source,
        "referee_commit": git(ROOT, "rev-parse", "HEAD"), "platform": platform.platform(), "machine": platform.machine(),
        "versions": versions, "rustc": rustc, "arms": arms, "benchmarks": names,
        "medians": {arm: pyperf_medians(out / "raw" / f"{arm}.json") for arm in arms},
        "cold_import_seconds": cold, "problems": problems,
        "files": {p.name: sha256_file(p) for p in sorted((out / "raw").iterdir())},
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
    b = sub.add_parser("bench")
    b.add_argument("--library", required=True)
    b.add_argument("--arms-dir", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--fast", action="store_true")
    b.add_argument("--environment", default="local")
    b.set_defaults(fn=cmd_bench)
    args = parser.parse_args()
    if args.command == "verdict" and args.commit and not (args.lock_tag and args.lock_commit):
        parser.error("full mode needs --lock-tag and --lock-commit from oracle.lock")
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
