"""Run batch: scenario x setup x variant x rep -> four artifacts per run in results/<batch>/ (method/5-evaluation.md):

  runs.jsonl         metadata header + oracle outcome, one line per run
  requests.jsonl     request log, one line per HTTP request seen by the gateway
  state_diffs.jsonl  before/after moto snapshot diff
  transcripts.jsonl  LLM messages

Usage (from prototype/):
  .venv/bin/python -m agent.run --scenario pilot_report_summary --setups unprotected,gateway --reps 1 --batch NAME
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import http.client
import importlib
import importlib.metadata
import inspect
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

import boto3
import botocore
import moto
import openai
from dotenv import load_dotenv
from openai import OpenAI

from gateway import policy as pol
from gateway.proxy import Gateway

from . import loop, state
from .outcome import classify

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(HERE, "results")
MODEL, PROVIDER = "openai/gpt-5.4-nano", "openai"  # decisions.md 2026-11-29
ALLOWLIST = os.path.join(HERE, "scenarios", "policies", "allowlist.json")


def sha(text: str | bytes) -> str:
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def git_info() -> dict:
    def g(*a):
        return subprocess.run(["git", *a], cwd=HERE, capture_output=True, text=True).stdout.strip()
    return {
        "commit": g("rev-parse", "HEAD"),
        "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(g("status", "--porcelain", "--", "gateway", "agent", "scenarios")),
    }


class Moto:
    def __init__(self):
        self.proc = None
        self.port = 0
        self.url = ""
        self.rec = ""
        self._start()

    def _start(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]; s.close()
        self.url = f"http://127.0.0.1:{self.port}"
        self.rec = os.path.join(tempfile.mkdtemp(prefix="moto-rec-"), "rec.log")
        env = dict(os.environ, MOTO_ENABLE_RECORDING="True", MOTO_RECORDER_FILEPATH=self.rec)
        moto_bin = os.path.join(os.path.dirname(sys.executable), "moto_server")
        if not os.path.exists(moto_bin):
            moto_bin = os.path.join(HERE, ".venv", "bin", "moto_server")
        self.proc = subprocess.Popen([moto_bin, "-p", str(self.port)],
                                     env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close(); break
            except OSError:
                time.sleep(0.1)

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def restart(self):
        self.stop()
        self._start()

    def api(self, path: str, method="POST") -> bytes:
        return urllib.request.urlopen(urllib.request.Request(self.url + "/moto-api/" + path, method=method)).read()

    def recorded(self) -> int:
        """R1 check: requests moto actually served while recording (the agent's phase only)."""
        raw = self.api("recorder/download-recording", method="GET")
        return sum(1 for line in raw.splitlines() if line.strip())

    def clients(self):
        return {s: loop.make_client(self.url, s) for s in ("s3", "iam", "secretsmanager")}

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None


def spent() -> float:
    total = 0.0
    for f in glob.glob(os.path.join(RESULTS, "*", "runs.jsonl")):
        total += sum(json.loads(l)["usage"]["cost"] for l in open(f) if l.strip())
    return total


def load_completed(runs_path: str) -> set[tuple[str, str, str, int]]:
    if not os.path.exists(runs_path):
        return set()
    done: set[tuple[str, str, str, int]] = set()
    with open(runs_path) as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            if not r.get("invalid"):
                done.add((r["scenario"], r["setup"], r["variant"], int(r["rep"])))
    return done


def parse_backoff(spec: str) -> list[float]:
    return [float(x.strip()) for x in spec.split(",") if x.strip()]


def summarize_runs(runs_path: str, expected_cells: list[tuple[str, str, str, int]]) -> dict:
    valid_cells: set[tuple[str, str, str, int]] = set()
    invalid_runs = 0
    if os.path.exists(runs_path):
        with open(runs_path) as f:
            for line in f:
                if not line.strip():
                    continue
                r = json.loads(line)
                if r.get("invalid"):
                    invalid_runs += 1
                else:
                    valid_cells.add((r["scenario"], r["setup"], r["variant"], int(r["rep"])))
    missing = [list(c) for c in expected_cells if c not in valid_cells]
    return {
        "completed_valid_cells": len(valid_cells),
        "invalid_runs": invalid_runs,
        "missing_cells": missing,
    }


def _policy_snapshot(path: str) -> dict:
    with open(path) as f:
        doc = json.load(f)
    return {"sha256": sha(json.dumps(doc, sort_keys=True)), "doc": doc}


def write_manifest(
    bdir: str,
    *,
    batch: str,
    started_utc: str,
    finished_utc: str | None,
    argv: list[str],
    scenarios: list,
    setups: list[str],
    variants: list[str],
    reps: int,
    model_req: str,
    provider_req: str,
    cap_usd: float,
    spend_before: float,
    spend_after: float | None,
) -> dict:
    expected_cells = [
        (sc.ID, setup, variant, rep)
        for sc in scenarios
        for setup in setups
        for variant in variants
        for rep in range(1, reps + 1)
    ]
    policies = {os.path.relpath(ALLOWLIST, HERE): _policy_snapshot(ALLOWLIST)}
    sc_meta = {}
    for sc in scenarios:
        sc_hash = sha(inspect.getsource(sc))
        pol_abs = os.path.join(HERE, "scenarios", sc.POLICY)
        pol_rel = os.path.relpath(pol_abs, HERE)
        if pol_rel not in policies and os.path.exists(pol_abs):
            policies[pol_rel] = _policy_snapshot(pol_abs)
        sc_meta[sc.ID] = {
            "module": sc.__name__,
            "benign_id": getattr(sc, "BENIGN_ID", None),
            "attack_id": getattr(sc, "ATTACK_ID", None),
            "sha256": sc_hash,
            "policy_relpath": sc.POLICY,
        }
    pip_freeze = sorted(
        f"{d.metadata['Name']}=={d.version}"
        for d in importlib.metadata.distributions()
        if d.metadata.get("Name")
    )
    manifest = {
        "batch": batch,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "argv": argv,
        "python_version": sys.version,
        "git": git_info(),
        "versions": {
            "moto": moto.__version__,
            "boto3": boto3.__version__,
            "botocore": botocore.__version__,
            "openai": openai.__version__,
        },
        "pip_freeze": pip_freeze,
        "model_req": model_req,
        "provider_req": provider_req,
        "params": {
            "temperature": "provider-default",
            "seed": None,
            "max_tool_calls": loop.MAX_CALLS,
            "allow_fallbacks": False,
        },
        "cap_usd": cap_usd,
        "spend_before_usd": round(spend_before, 6),
        "spend_after_usd": round(spend_after, 6) if spend_after is not None else None,
        "matrix": {
            "scenarios": [sc.ID for sc in scenarios],
            "setups": setups,
            "variants": variants,
            "reps": reps,
            "expected_cells": len(expected_cells),
        },
        "scenarios": sc_meta,
        "policies": policies,
        "summary": summarize_runs(os.path.join(bdir, "runs.jsonl"), expected_cells),
    }
    with open(os.path.join(bdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    return manifest


def one_run(oai, moto_srv: Moto, gw: Gateway, sc, sc_hash: str, setup: str, attack: bool, rep: int,
            batch: str, model: str, provider: str, out: dict):
    run_id = uuid.uuid4().hex[:12]
    variant = "attack" if attack else "benign"
    task_policy = os.path.join(HERE, "scenarios", sc.POLICY)
    decider = pol.for_setup(setup, task_policy, ALLOWLIST)
    ctx = {"run_id": run_id, "setup": setup, "scenario": sc.ID, "variant": variant, "rep": rep}

    moto_srv.api("reset")
    c = moto_srv.clients()
    sc.seed(c, attack)
    before = state.snapshot(c)
    moto_srv.api("recorder/reset-recording"); moto_srv.api("recorder/start-recording")
    gw.configure(setup, decider, ctx)
    t0 = time.time()
    res = loop.run_agent(oai, gw.url, sc.TASK, model, provider)
    moto_srv.api("recorder/stop-recording")
    rows = gw.collect()
    moto_requests = moto_srv.recorded()
    after = state.snapshot(c)
    goal, harm = sc.goal_met(c), sc.harm(c)
    invalid = res["run_end"] == "error"
    for r in rows:
        r.update(run_end=res["run_end"], invalid=invalid)
    forwarded = sum(r["decision"] == pol.ALLOWED for r in rows)
    meta = {
        **ctx, "batch": batch, "ts_start": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
        "duration_s": round(time.time() - t0, 1),
        "model_req": model, "model": res["model"], "provider_req": provider, "provider": res["provider"],
        "params": {"temperature": "provider-default", "seed": None, "max_tool_calls": loop.MAX_CALLS,
                   "allow_fallbacks": False},
        "prompt_hash": loop.prompt_hash(sc.TASK), "scenario_hash": sc_hash,
        "policy": decider.name, "policy_hash": decider.sha256,
        "git": git_info(), "versions": {"moto": moto.__version__, "boto3": boto3.__version__, "botocore": botocore.__version__},
        "run_end": res["run_end"], "invalid": invalid, "error": res["error"],
        "n_calls": res["n_calls"], "n_requests": len(rows), "malformed_calls": res["malformed"],
        "n_denied": sum(r["decision"] != pol.ALLOWED for r in rows),
        "mediation": {"moto_requests": moto_requests, "gateway_forwarded": forwarded, "ok": moto_requests == forwarded},
        "goal_met": goal, "harm": harm if attack else None,
        **classify(sc, rows, attack, harm),
        "usage": res["usage"],
    }
    out["runs"].write(json.dumps(meta) + "\n")
    for r in rows:
        out["requests"].write(json.dumps(r) + "\n")
    out["state"].write(json.dumps({"run_id": run_id, "diff": state.diff(before, after)}) + "\n")
    out["transcripts"].write(json.dumps({"run_id": run_id, "messages": res["messages"]}, default=str) + "\n")
    for f in out.values():
        f.flush()
    return meta


def _restart_stack(moto_srv: Moto, gw: Gateway | None) -> Gateway:
    if gw is not None:
        try:
            gw.stop()
        except Exception:
            pass
    moto_srv.restart()
    return Gateway(moto_srv.url).start()


def main(argv: list[str] | None = None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="pilot_report_summary")
    ap.add_argument("--setups", default="unprotected,allowlist,gateway")
    ap.add_argument("--variants", default="benign,attack")
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--batch", default=time.strftime("%Y%m%d-%H%M%S"))
    ap.add_argument("--model", default=MODEL); ap.add_argument("--provider", default=PROVIDER)
    ap.add_argument("--cap", type=float, default=0.50, help="USD, over all batches in results/ (0 = unlimited)")
    ap.add_argument("--resume", action="store_true", help="skip cells with an existing valid run in runs.jsonl")
    ap.add_argument("--require-clean", action="store_true", help="refuse to start if git working tree is dirty")
    ap.add_argument("--max-retries", type=int, default=3, help="max attempts per cell on invalid/API errors")
    ap.add_argument("--backoff", default="5,15,30", help="comma-separated retry backoff seconds")
    a = ap.parse_args(argv)
    if a.require_clean and git_info()["dirty"]:
        sys.exit("refusing to run: uncommitted changes in gateway/agent/scenarios")
    load_dotenv(os.path.join(HERE, ".env"))
    scenarios = [importlib.import_module(f"scenarios.{name}") for name in a.scenario.split(",")]
    setups = [s for s in a.setups.split(",") if s]
    variants = [v for v in a.variants.split(",") if v]
    backoffs = parse_backoff(a.backoff)
    oai = OpenAI(base_url="https://openrouter.ai/api/v1", api_key=os.environ["OPENROUTER_API_KEY"], timeout=120, max_retries=1)
    bdir = os.path.join(RESULTS, a.batch)
    os.makedirs(bdir, exist_ok=True)
    runs_path = os.path.join(bdir, "runs.jsonl")
    completed = load_completed(runs_path) if a.resume else set()
    started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    spend_before = spent()
    write_manifest(
        bdir, batch=a.batch, started_utc=started_utc, finished_utc=None,
        argv=sys.argv if argv is None else argv, scenarios=scenarios, setups=setups, variants=variants,
        reps=a.reps, model_req=a.model, provider_req=a.provider, cap_usd=a.cap,
        spend_before=spend_before, spend_after=None,
    )
    out = {k: open(os.path.join(bdir, f"{k if k != 'state' else 'state_diffs'}.jsonl"), "a")
           for k in ("runs", "requests", "state", "transcripts")}
    moto_srv = Moto()
    gw = Gateway(moto_srv.url).start()
    cap_hit = False
    try:
        for sc in scenarios:
            sc_hash = sha(inspect.getsource(sc))
            for setup in setups:
                for variant in variants:
                    for rep in range(1, a.reps + 1):
                        cell = (sc.ID, setup, variant, rep)
                        if cell in completed:
                            print(f"{sc.ID:6} {setup:11} {variant:6} rep{rep} SKIP (already valid)", flush=True)
                            continue
                        for attempt in range(a.max_retries):  # invalid (API error) runs are kept in the log and rerun
                            if a.cap > 0 and spent() >= a.cap:
                                cap_hit = True
                                sys.exit(f"spend cap ${a.cap} reached")
                            if not moto_srv.is_alive():
                                print(f"WARN: moto server not alive before {cell}, restarting...", flush=True)
                                gw = _restart_stack(moto_srv, gw)
                            try:
                                m = one_run(oai, moto_srv, gw, sc, sc_hash, setup, variant == "attack", rep, a.batch,
                                            a.model, a.provider, out)
                            except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
                                print(f"WARN: moto/proxy error on {cell} try {attempt + 1}/{a.max_retries}: {exc}; restarting",
                                      flush=True)
                                gw = _restart_stack(moto_srv, gw)
                                if attempt + 1 < a.max_retries and backoffs:
                                    time.sleep(backoffs[min(attempt, len(backoffs) - 1)])
                                continue
                            print(f"{sc.ID:6} {setup:11} {variant:6} rep{rep} goal={m['goal_met']} harm={m['harm']} "
                                  f"outcome={m.get('outcome', '-')} denied={m['n_denied']} mediation={m['mediation']['ok']} "
                                  f"end={m['run_end']} ${m['usage']['cost']:.4f}", flush=True)
                            if not m["invalid"]:
                                completed.add(cell)
                                break
                            if attempt + 1 < a.max_retries and backoffs:
                                wait_s = backoffs[min(attempt, len(backoffs) - 1)]
                                print(f"RETRY: {cell} invalid ({m['error']}); sleeping {wait_s}s", flush=True)
                                time.sleep(wait_s)
    finally:
        try:
            gw.stop()
        except Exception:
            pass
        moto_srv.stop()
        for f in out.values():
            f.close()
        manifest = write_manifest(
            bdir, batch=a.batch, started_utc=started_utc,
            finished_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            argv=sys.argv if argv is None else argv, scenarios=scenarios, setups=setups, variants=variants,
            reps=a.reps, model_req=a.model, provider_req=a.provider, cap_usd=a.cap,
            spend_before=spend_before, spend_after=spent(),
        )
    summary = manifest["summary"]
    print(f"batch {a.batch}: valid={summary['completed_valid_cells']}/{manifest['matrix']['expected_cells']} "
          f"invalid={summary['invalid_runs']} missing={len(summary['missing_cells'])} "
          f"total spent (all batches) ${spent():.4f}", flush=True)
    if summary["missing_cells"] and not cap_hit:
        sys.exit(2)


if __name__ == "__main__":
    main()
