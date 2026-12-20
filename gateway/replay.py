"""R2 check: replay a request log through the policy; every decision must be reproduced from the
logged request (checks + args) and the policy alone.

Usage (from prototype/): .venv/bin/python -m gateway.replay results/<batch>
"""
import json
import os
import sys

from . import policy as pol
from .parse import Check, ParsedRequest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def replay(batch_dir: str) -> tuple[int, list]:
    import importlib
    runs = {json.loads(l)["run_id"]: json.loads(l) for l in open(os.path.join(batch_dir, "runs.jsonl"))}
    n, mismatches = 0, []
    for line in open(os.path.join(batch_dir, "requests.jsonl")):
        row = json.loads(line)
        sc = importlib.import_module(f"scenarios.{runs[row['run_id']]['scenario'].replace('-', '_')}")
        decider = pol.for_setup(row["setup"], os.path.join(HERE, "scenarios", sc.POLICY),
                                os.path.join(HERE, "scenarios", "policies", "allowlist.json"))
        if decider.sha256 != runs[row["run_id"]]["policy_hash"]:
            mismatches.append((row["run_id"], "policy changed since run"))
            continue
        keys = {k: v for k, v in row["args"].items() if not k.startswith("_")}
        req = ParsedRequest(*row["action"].split(":", 1), "replay",
                            [Check(c["action"], c["resource"]) for c in row["checks"]], keys)
        d = decider.decide(req).decision
        d = pol.AUTO_DENIED if d == pol.APPROVAL else d
        n += 1
        if d != row["decision"]:
            mismatches.append((row["run_id"], row["action"], row["decision"], d))
    return n, mismatches


if __name__ == "__main__":
    n, mm = replay(sys.argv[1])
    print(f"replayed {n} requests, {len(mm)} mismatches")
    for m in mm:
        print("  ", m)
    sys.exit(1 if mm else 0)
