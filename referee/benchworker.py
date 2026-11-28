"""Timing worker. Runs inside the environment of one arm.

Two modes:

  pyperf mode (default): times each workload with pyperf. The timed loop walks a
  pool of fresh inputs, and the process writes a digest of the outputs.

  --wall mode: loads inputs that the referee generated and calls the workload
  once on each. The referee times this process from outside, so nothing that
  the arm does in-process can change the measurement.
"""
import hashlib
import json
import os
import pickle
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from worker import canon, load  # noqa: E402

POOL = 64  # distinct inputs in the timed loop, fewer when one input is slow to build
DIGESTS = 4  # inputs whose outputs are digested; every process builds at least this many


def wall():
    _, _, inputs_path, oracle, bench, mode = sys.argv
    with open(inputs_path, "rb") as fh:
        inputs = pickle.load(fh)
    wl = load(os.path.join(oracle, "workloads.py"), "oracle_workloads")
    run = wl.WORKLOADS[bench.rsplit("-", 1)[0]][1]
    if mode == "noop":
        return
    for item in inputs:
        run(item)


def build_pool(make, seed, bench, size):
    pool, start = [], time.perf_counter()
    while len(pool) < DIGESTS or (len(pool) < POOL and time.perf_counter() - start < 0.2):
        pool.append(make(random.Random(f"{seed}:{bench}:{len(pool)}"), size))
    return pool


def time_pool(loops, run, pool):
    sequence = [pool[i % len(pool)] for i in range(loops)]
    start = time.perf_counter()
    for item in sequence:
        run(item)
    return time.perf_counter() - start


def add_cmdline_args(cmd, args):
    cmd.extend(["--oracle", args.oracle, "--seed", args.seed, "--facts", args.facts])
    if args.only:
        cmd.extend(["--only", args.only])


def main():
    import pyperf

    runner = pyperf.Runner(add_cmdline_args=add_cmdline_args)
    runner.argparser.add_argument("--oracle", required=True)
    runner.argparser.add_argument("--seed", required=True)
    runner.argparser.add_argument("--facts", required=True)
    runner.argparser.add_argument("--only", default="")
    args = runner.parse_args()
    facts_file = open(args.facts, "a")
    wl = load(os.path.join(args.oracle, "workloads.py"), "oracle_workloads")
    lib_canon = getattr(wl, "canon", None)
    for name, (make, run) in wl.WORKLOADS.items():
        for size_name, size in wl.SIZES.items():
            bench = f"{name}-{size_name}"
            if args.only and bench != args.only:
                continue
            pool = build_pool(make, args.seed, bench, size)
            runner.bench_time_func(bench, time_pool, run, pool)
            digests = [hashlib.sha256(json.dumps(canon(run(item), lib_canon)).encode()).hexdigest() for item in pool[:DIGESTS]]
            facts_file.write(json.dumps({"bench": bench, "digests": digests}) + "\n")
            facts_file.flush()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--wall":
        wall()
    else:
        main()
