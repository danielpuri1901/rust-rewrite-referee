"""Timing worker. Runs inside the environment of one arm, under pyperf.

Every process that times a workload also writes a digest of the workload's
output and a repeat-call ratio. The referee compares both across arms, so a
port cannot return different answers, or cached answers, while it is timed.
"""
import hashlib
import json
import os
import random
import sys
import time

import pyperf

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from worker import canon, load  # noqa: E402


def add_cmdline_args(cmd, args):
    cmd.extend(["--oracle", args.oracle, "--seed", args.seed, "--facts", args.facts])
    if args.only:
        cmd.extend(["--only", args.only])


def median(values):
    values = sorted(values)
    return values[len(values) // 2]


def main():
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
            data = make(random.Random(f"{args.seed}:{bench}"), size)
            runner.bench_func(bench, run, data)
            # Facts from the same process that was timed.
            digest = hashlib.sha256(json.dumps(canon(run(data), lib_canon)).encode()).hexdigest()
            fresh, repeat = [], []
            for k in range(5):
                other = make(random.Random(f"{args.seed}:{bench}:fresh{k}"), size)
                t0 = time.perf_counter(); run(other); fresh.append(time.perf_counter() - t0)
                t0 = time.perf_counter(); run(data); repeat.append(time.perf_counter() - t0)
            facts_file.write(json.dumps({"bench": bench, "digest": digest, "repeat_over_fresh": median(repeat) / max(median(fresh), 1e-12)}) + "\n")
            facts_file.flush()


if __name__ == "__main__":
    main()
