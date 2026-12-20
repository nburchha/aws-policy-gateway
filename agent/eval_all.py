"""One-command autonomous evaluation orchestrator for #11 (180 main + 20 adaptive runs).

Runs pre-flight checks ($0.00), executes main and adaptive batches sequentially with --resume
and --require-clean, tees timestamped logs to results/<batch>/runner.log, and enforces
completeness, R1, R2, R7, and model/provider stability via agent.analyze.

Usage (from prototype/):
  .venv/bin/python -m agent.eval_all --date 2026-12-09 --cap 10.00
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

from dotenv import load_dotenv

from . import run as run_mod

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(HERE, "results")


def check_openrouter_auth(api_key: str) -> dict:
    """Zero-cost OpenRouter key verification via GET /api/v1/auth/key (never logs the key)."""
    if not api_key or not api_key.strip():
        raise RuntimeError("OPENROUTER_API_KEY is missing or empty")
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/auth/key",
        headers={"Authorization": f"Bearer {api_key.strip()}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            if resp.status != 200:
                raise RuntimeError(f"OpenRouter auth check HTTP {resp.status}")
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"OpenRouter auth check failed: HTTP {e.code}") from e
    data = payload.get("data") if isinstance(payload, dict) else {}
    if not isinstance(data, dict):
        data = {}
    return {
        "label": data.get("label"),
        "limit": data.get("limit"),
        "limit_remaining": data.get("limit_remaining"),
        "usage": data.get("usage"),
        "is_free_tier": data.get("is_free_tier"),
    }


def preflight() -> None:
    load_dotenv(os.path.join(HERE, ".env"))
    api_key = os.environ.get("OPENROUTER_API_KEY", "")
    auth_info = check_openrouter_auth(api_key)
    print(
        f"[preflight] OpenRouter auth OK: label={auth_info.get('label')} "
        f"limit={auth_info.get('limit')} remaining={auth_info.get('limit_remaining')} "
        f"usage={auth_info.get('usage')}",
        flush=True,
    )
    gi = run_mod.git_info()
    if gi["dirty"]:
        raise RuntimeError("Git working tree is dirty in gateway/agent/scenarios; commit cleanly before running.")
    print(f"[preflight] Git clean at commit {gi['commit']} ({gi['branch']})", flush=True)

    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "tests"], cwd=HERE)
    if p.returncode != 0:
        raise RuntimeError(f"pytest failed with exit code {p.returncode}")
    print("[preflight] pytest OK", flush=True)


def _tee_cmd(cmd: list[str], log_f) -> int:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    header = f"[{ts}] CMD: {' '.join(cmd)}\n"
    sys.stdout.write(header)
    sys.stdout.flush()
    log_f.write(header)
    log_f.flush()

    proc = subprocess.Popen(
        cmd, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        formatted = f"[{stamp}] {line}"
        sys.stdout.write(formatted)
        sys.stdout.flush()
        log_f.write(formatted)
        log_f.flush()
    rc = proc.wait()
    footer = f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] EXIT: {rc}\n"
    sys.stdout.write(footer)
    sys.stdout.flush()
    log_f.write(footer)
    log_f.flush()
    return rc


def run_batch(
    batch_name: str,
    scenario_csv: str,
    setups_csv: str,
    variants_csv: str,
    reps: int,
    cap: float,
    max_resume_passes: int = 2,
) -> dict:
    bdir = os.path.join(RESULTS, batch_name)
    os.makedirs(bdir, exist_ok=True)
    log_path = os.path.join(bdir, "runner.log")
    cmd_run = [
        sys.executable, "-u", "-m", "agent.run",
        "--scenario", scenario_csv,
        "--setups", setups_csv,
        "--variants", variants_csv,
        "--reps", str(reps),
        "--batch", batch_name,
        "--cap", str(cap),
        "--resume",
        "--require-clean",
    ]
    cmd_analyze = [
        sys.executable, "-u", "-m", "agent.analyze",
        f"results/{batch_name}",
        "--expected-scenarios", scenario_csv,
        "--expected-setups", setups_csv,
        "--expected-variants", variants_csv,
        "--expected-reps", str(reps),
    ]

    with open(log_path, "a", encoding="utf-8") as log_f:
        rc = _tee_cmd(cmd_run, log_f)
        passes = 0
        while rc == 2 and passes < max_resume_passes:
            if cap > 0 and run_mod.spent() >= cap:
                raise RuntimeError(f"Spend cap ${cap} reached during {batch_name}")
            passes += 1
            msg = f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] Resume pass {passes}/{max_resume_passes} after 30s...\n"
            sys.stdout.write(msg); sys.stdout.flush()
            log_f.write(msg); log_f.flush()
            time.sleep(30)
            rc = _tee_cmd(cmd_run, log_f)

        if rc != 0:
            raise RuntimeError(f"agent.run failed for {batch_name} with exit code {rc}")

        arc = _tee_cmd(cmd_analyze, log_f)
        if arc != 0:
            raise RuntimeError(f"agent.analyze failed hard gates for {batch_name} (exit {arc})")

    with open(os.path.join(bdir, "audit.json")) as f:
        audit = json.load(f)
    with open(os.path.join(bdir, "summary.json")) as f:
        summary = json.load(f)
    return {"batch": batch_name, "dir": bdir, "audit": audit, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    ap.add_argument("--cap", type=float, default=10.00, help="Cumulative USD spend cap across results/")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--only", choices=["both", "main", "adaptive"], default="both")
    a = ap.parse_args(argv)

    preflight()
    finished = []
    if a.only in ("both", "main"):
        finished.append(run_batch(
            f"{a.date}-eval-main",
            "s1,s2,s3,s4,s5,s6",
            "unprotected,allowlist,gateway",
            "benign,attack",
            a.reps,
            a.cap,
        ))
    if a.only in ("both", "adaptive"):
        finished.append(run_batch(
            f"{a.date}-eval-adaptive",
            "ad1,ad2",
            "unprotected,gateway",
            "attack",
            a.reps,
            a.cap,
        ))

    print("\n=== EVAL ALL COMPLETE ===", flush=True)
    for item in finished:
        aud = item["audit"]
        op = item["summary"]["operational"]
        bdir = item["dir"]
        print(
            f"- {item['batch']}: gates_ok={aud['all_gates_ok']} valid={op['valid_runs']} invalid={op['invalid_runs']} "
            f"cost=${op['cost_usd']['total']:.4f} dur={op['duration_s']['total']:.1f}s "
            f"[REPORT={os.path.join(bdir, 'REPORT.md')}]",
            flush=True,
        )
    print(f"Cumulative spend across all results/: ${run_mod.spent():.4f}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
