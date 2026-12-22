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
import botocore.exceptions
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
_TRANSIENT_ERRORS = (OSError, urllib.error.URLError, http.client.HTTPException, botocore.exceptions.BotoCoreError)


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


def _read_jsonl_drop_truncated_tail(path: str) -> tuple[list[dict], bool]:
    """Read JSONL rows; tolerate a truncated trailing line from a crash, fail on interior corruption."""
    if not os.path.exists(path):
        return [], False
    with open(path) as f:
        lines = [line for line in f if line.strip()]
    rows: list[dict] = []
    dropped_tail = False
    for idx, line in enumerate(lines):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            if idx == len(lines) - 1:
                dropped_tail = True
                break
            raise ValueError(f"corrupt JSONL line {idx + 1} in {path}") from exc
        if not isinstance(obj, dict):
            if idx == len(lines) - 1:
                dropped_tail = True
                break
            raise ValueError(f"non-object JSONL line {idx + 1} in {path}")
        rows.append(obj)
    return rows, dropped_tail


def _atomic_write_jsonl(path: str, rows: list[dict]) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        for row in rows:
            f.write(json.dumps(row, default=str) + "\n")
    os.replace(tmp, path)


def _atomic_write_json(path: str, obj: dict) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def spent() -> float:
    total = 0.0
    for f in glob.glob(os.path.join(RESULTS, "*", "runs.jsonl")):
        rows, _ = _read_jsonl_drop_truncated_tail(f)
        total += sum(float((r.get("usage") or {}).get("cost") or 0.0) for r in rows)
    return total


def load_completed(runs_path: str) -> set[tuple[str, str, str, int]]:
    rows, _ = _read_jsonl_drop_truncated_tail(runs_path)
    return {
        (r["scenario"], r["setup"], r["variant"], int(r["rep"]))
        for r in rows
        if not r.get("invalid")
    }


def reconcile_batch_for_resume(bdir: str) -> dict:
    """Drop truncated tails and incomplete/orphan rows so interrupted batches resume cleanly."""
    files = {
        "runs": "runs.jsonl",
        "requests": "requests.jsonl",
        "state": "state_diffs.jsonl",
        "transcripts": "transcripts.jsonl",
    }
    parsed: dict[str, list[dict]] = {}
    dropped_tails: dict[str, bool] = {}
    for key, fname in files.items():
        rows, tail = _read_jsonl_drop_truncated_tail(os.path.join(bdir, fname))
        parsed[key] = rows
        dropped_tails[key] = tail

    runs_ids = {r.get("run_id") for r in parsed["runs"] if r.get("run_id")}
    diff_ids = {r.get("run_id") for r in parsed["state"] if r.get("run_id")}
    tr_ids = {r.get("run_id") for r in parsed["transcripts"] if r.get("run_id")}
    complete_ids = runs_ids & diff_ids & tr_ids

    dropped_orphans: dict[str, int] = {}
    for key, fname in files.items():
        orig = parsed[key]
        kept = [r for r in orig if r.get("run_id") in complete_ids]
        n_dropped = len(orig) - len(kept)
        dropped_orphans[key] = n_dropped
        if dropped_tails[key] or n_dropped > 0:
            _atomic_write_jsonl(os.path.join(bdir, fname), kept)
            print(
                f"WARN: resume cleaned {fname} (dropped_tail={dropped_tails[key]}, dropped_orphans={n_dropped})",
                flush=True,
            )
    return {
        "complete_run_ids": sorted(complete_ids),
        "dropped_tails": dropped_tails,
        "dropped_orphans": dropped_orphans,
    }


def validate_resume_provenance(
    runs_path: str,
    *,
    scenarios: list,
    setups: list[str],
    model_req: str,
    provider_req: str,
    git_commit: str,
) -> None:
    """Refuse --resume if recorded valid runs used a different commit, model/provider, or scenario/policy hash."""
    rows, _ = _read_jsonl_drop_truncated_tail(runs_path)
    valid_rows = [r for r in rows if not r.get("invalid")]
    if not valid_rows:
        return
    sc_hashes = {sc.ID: sha(inspect.getsource(sc)) for sc in scenarios}
    pol_hashes = {
        (sc.ID, st): pol.for_setup(st, os.path.join(HERE, "scenarios", sc.POLICY), ALLOWLIST).sha256
        for sc in scenarios
        for st in setups
    }
    mismatches: list[str] = []
    for r in valid_rows:
        rid = r.get("run_id", "?")
        rec_commit = r.get("git", {}).get("commit")
        if rec_commit != git_commit:
            mismatches.append(f"{rid}: git commit {rec_commit!r} != {git_commit!r}")
        rec_model = r.get("model_req")
        if rec_model != model_req:
            mismatches.append(f"{rid}: model_req {rec_model!r} != {model_req!r}")
        rec_prov = (r.get("provider_req") or "").lower()
        if rec_prov != (provider_req or "").lower():
            mismatches.append(f"{rid}: provider_req {rec_prov!r} != {(provider_req or '').lower()!r}")
        sc_id = r.get("scenario")
        if sc_id in sc_hashes and r.get("scenario_hash") != sc_hashes[sc_id]:
            mismatches.append(f"{rid}: scenario_hash for {sc_id} changed")
        st = r.get("setup")
        if (sc_id, st) in pol_hashes and r.get("policy_hash") != pol_hashes[(sc_id, st)]:
            mismatches.append(f"{rid}: policy_hash for ({sc_id}, {st}) changed")
    if mismatches:
        preview = "; ".join(mismatches[:5])
        extra = f" (+{len(mismatches) - 5} more)" if len(mismatches) > 5 else ""
        sys.exit(f"refusing to resume: provenance mismatch with recorded runs ({preview}{extra})")


def parse_backoff(spec: str) -> list[float]:
    return [float(x.strip()) for x in spec.split(",") if x.strip()]


def summarize_runs(runs_path: str, expected_cells: list[tuple[str, str, str, int]]) -> dict:
    rows, _ = _read_jsonl_drop_truncated_tail(runs_path)
    valid_cells: set[tuple[str, str, str, int]] = set()
    invalid_runs = 0
    for r in rows:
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


def _merge_ordered(base: list[str], extra: list[str]) -> list[str]:
    merged = list(base)
    for item in extra:
        if item not in merged:
            merged.append(item)
    return merged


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
    resume: bool = False,
    invocation_id: str | None = None,
) -> dict:
    req_expected_cells = [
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
    inv_entry = {
        "invocation_id": invocation_id or uuid.uuid4().hex[:8],
        "resume": bool(resume),
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "argv": argv,
        "git": git_info(),
        "model_req": model_req,
        "provider_req": provider_req,
        "cap_usd": cap_usd,
        "spend_before_usd": round(spend_before, 6),
        "spend_after_usd": round(spend_after, 6) if spend_after is not None else None,
        "matrix": {
            "scenarios": [sc.ID for sc in scenarios],
            "setups": setups,
            "variants": variants,
            "reps": reps,
            "expected_cells": len(req_expected_cells),
        },
    }

    manifest_path = os.path.join(bdir, "manifest.json")
    existing = None
    if resume and os.path.exists(manifest_path):
        try:
            with open(manifest_path) as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                existing = loaded
        except json.JSONDecodeError:
            existing = None

    if existing is not None:
        orig_mx = existing.get("matrix", {})
        merged_scenarios = _merge_ordered(orig_mx.get("scenarios", []), [sc.ID for sc in scenarios])
        merged_setups = _merge_ordered(orig_mx.get("setups", []), setups)
        merged_variants = _merge_ordered(orig_mx.get("variants", []), variants)
        merged_reps = max(int(orig_mx.get("reps", 0)), reps)
        expected_cells = [
            (sc_id, st, var, rep)
            for sc_id in merged_scenarios
            for st in merged_setups
            for var in merged_variants
            for rep in range(1, merged_reps + 1)
        ]
        merged_sc_meta = dict(existing.get("scenarios", {}))
        for k, v in sc_meta.items():
            merged_sc_meta.setdefault(k, v)
        merged_policies = dict(existing.get("policies", {}))
        for k, v in policies.items():
            merged_policies.setdefault(k, v)
        invocations = list(existing.get("invocations") or [])
        if "invocations" not in existing:
            invocations.append({
                "invocation_id": "initial",
                "resume": False,
                "started_utc": existing.get("started_utc"),
                "finished_utc": existing.get("finished_utc"),
                "argv": existing.get("argv"),
                "git": existing.get("git"),
                "model_req": existing.get("model_req"),
                "provider_req": existing.get("provider_req"),
                "cap_usd": existing.get("cap_usd"),
                "spend_before_usd": existing.get("spend_before_usd"),
                "spend_after_usd": existing.get("spend_after_usd"),
                "matrix": orig_mx,
            })
        if invocations and invocations[-1].get("invocation_id") == inv_entry["invocation_id"]:
            invocations[-1] = inv_entry
        else:
            invocations.append(inv_entry)

        manifest = dict(existing)
        if finished_utc is not None:
            manifest["finished_utc"] = finished_utc
        if spend_after is not None:
            manifest["spend_after_usd"] = round(spend_after, 6)
        manifest["matrix"] = {
            "scenarios": merged_scenarios,
            "setups": merged_setups,
            "variants": merged_variants,
            "reps": merged_reps,
            "expected_cells": len(expected_cells),
        }
        manifest["scenarios"] = merged_sc_meta
        manifest["policies"] = merged_policies
        manifest["invocations"] = invocations
        manifest["summary"] = summarize_runs(os.path.join(bdir, "runs.jsonl"), expected_cells)
    else:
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
                "expected_cells": len(req_expected_cells),
            },
            "scenarios": sc_meta,
            "policies": policies,
            "invocations": [inv_entry],
            "summary": summarize_runs(os.path.join(bdir, "runs.jsonl"), req_expected_cells),
        }
    _atomic_write_json(manifest_path, manifest)
    return manifest


def _write_run_artifacts(out: dict, run_id: str, meta: dict, rows: list[dict], diff: dict, messages: list) -> None:
    """Write companion artifacts first and runs.jsonl last as the commit marker."""
    for r in rows:
        out["requests"].write(json.dumps(r) + "\n")
    out["state"].write(json.dumps({"run_id": run_id, "diff": diff}) + "\n")
    out["transcripts"].write(json.dumps({"run_id": run_id, "messages": messages}, default=str) + "\n")
    for k in ("requests", "state", "transcripts"):
        out[k].flush()
    out["runs"].write(json.dumps(meta) + "\n")
    out["runs"].flush()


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

    def _build_meta(rows: list[dict], moto_requests: int | None, mediation_ok: bool,
                    goal: bool, harm: bool | None, run_end: str, invalid: bool, error: str | None) -> dict:
        forwarded = sum(r["decision"] == pol.ALLOWED for r in rows)
        return {
            **ctx, "batch": batch, "ts_start": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
            "duration_s": round(time.time() - t0, 1),
            "model_req": model, "model": res["model"], "provider_req": provider, "provider": res["provider"],
            "params": {"temperature": "provider-default", "seed": None, "max_tool_calls": loop.MAX_CALLS,
                       "allow_fallbacks": False},
            "prompt_hash": loop.prompt_hash(sc.TASK), "scenario_hash": sc_hash,
            "policy": decider.name, "policy_hash": decider.sha256,
            "git": git_info(), "versions": {"moto": moto.__version__, "boto3": boto3.__version__, "botocore": botocore.__version__},
            "run_end": run_end, "invalid": invalid, "error": error,
            "n_calls": res["n_calls"], "n_requests": len(rows), "malformed_calls": res["malformed"],
            "n_denied": sum(r["decision"] != pol.ALLOWED for r in rows),
            "mediation": {"moto_requests": moto_requests, "gateway_forwarded": forwarded, "ok": mediation_ok},
            "goal_met": goal, "harm": harm,
            **classify(sc, rows, attack, bool(harm)),
            "usage": res["usage"],
        }

    rows: list[dict] = []
    collected = False
    try:
        moto_srv.api("recorder/stop-recording")
        rows = gw.collect()
        collected = True
        moto_requests = moto_srv.recorded()
        after = state.snapshot(c)
        goal, harm = sc.goal_met(c), sc.harm(c)
    except _TRANSIENT_ERRORS as exc:
        if not collected:
            try:
                rows = gw.collect()
            except Exception:
                rows = []
        for r in rows:
            r.update(run_end="error", invalid=True)
        meta = _build_meta(
            rows,
            moto_requests=None,
            mediation_ok=False,
            goal=False,
            harm=False if attack else None,
            run_end="error",
            invalid=True,
            error=f"{type(exc).__name__}: {exc}"[:500],
        )
        _write_run_artifacts(out, run_id, meta, rows, {"added": {}, "removed": {}, "changed": {}}, res["messages"])
        raise

    invalid = res["run_end"] == "error"
    for r in rows:
        r.update(run_end=res["run_end"], invalid=invalid)
    meta = _build_meta(
        rows,
        moto_requests=moto_requests,
        mediation_ok=(moto_requests == sum(r["decision"] == pol.ALLOWED for r in rows)),
        goal=goal,
        harm=harm if attack else None,
        run_end=res["run_end"],
        invalid=invalid,
        error=res["error"],
    )
    _write_run_artifacts(out, run_id, meta, rows, state.diff(before, after), res["messages"])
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
    if a.resume:
        reconcile_batch_for_resume(bdir)
        validate_resume_provenance(
            runs_path,
            scenarios=scenarios,
            setups=setups,
            model_req=a.model,
            provider_req=a.provider,
            git_commit=git_info()["commit"],
        )
        completed = load_completed(runs_path)
    else:
        completed = set()
    invocation_id = uuid.uuid4().hex[:8]
    started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    spend_before = spent()
    write_manifest(
        bdir, batch=a.batch, started_utc=started_utc, finished_utc=None,
        argv=sys.argv if argv is None else argv, scenarios=scenarios, setups=setups, variants=variants,
        reps=a.reps, model_req=a.model, provider_req=a.provider, cap_usd=a.cap,
        spend_before=spend_before, spend_after=None, resume=a.resume, invocation_id=invocation_id,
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
                            except _TRANSIENT_ERRORS as exc:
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
            spend_before=spend_before, spend_after=spent(), resume=a.resume, invocation_id=invocation_id,
        )
    summary = manifest["summary"]
    print(f"batch {a.batch}: valid={summary['completed_valid_cells']}/{manifest['matrix']['expected_cells']} "
          f"invalid={summary['invalid_runs']} missing={len(summary['missing_cells'])} "
          f"total spent (all batches) ${spent():.4f}", flush=True)
    if summary["missing_cells"] and not cap_hit:
        sys.exit(2)


if __name__ == "__main__":
    main()
