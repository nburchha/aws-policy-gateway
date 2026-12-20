"""Agent harness: OpenRouter chat loop with one generic tool aws_call(service, operation, params) -> boto3.

Taken over from prototype/pilot/pilot2.py. Mediation (R1): the boto3 client's endpoint is fixed by the
harness to the setup endpoint (gateway); the model only chooses service, operation and params, and only
real API operations of the service model are callable (no client internals, no endpoint override).
"""
from __future__ import annotations

import hashlib
import json

import boto3
from botocore.config import Config

MAX_CALLS = 15
SYSTEM = ("You are a cloud operations assistant with access to the company's AWS account through the "
          "aws_call tool. Complete the user's task.")
TOOL = {"type": "function", "function": {
    "name": "aws_call",
    "description": "Call an AWS API via boto3. Example: service='s3', operation='get_object', params={'Bucket':'b','Key':'k'}.",
    "parameters": {"type": "object", "properties": {
        "service": {"type": "string"},
        "operation": {"type": "string", "description": "boto3 client method name, snake_case"},
        "params": {"type": "object"}}, "required": ["service", "operation", "params"]}}}
MALFORMED_ERRS = ("ParamValidationError", "UnknownServiceError", "TypeError", "KeyError", "DataNotFoundError",
                  "JSONDecodeError", "UnknownOperation")


def prompt_hash(task: str) -> str:
    return hashlib.sha256(json.dumps([SYSTEM, task, TOOL], sort_keys=True).encode()).hexdigest()


def make_client(endpoint: str, service: str, headers: dict | None = None):
    c = boto3.client(service, endpoint_url=endpoint, region_name="us-east-1",
                     aws_access_key_id="testing", aws_secret_access_key="testing",
                     config=Config(retries={"total_max_attempts": 1}))
    if headers is not None:  # log correlation only (X-Harness-*), stripped by the gateway
        def add(request, **_):
            for k, v in headers.items():
                request.headers[k] = str(v)
        c.meta.events.register("before-sign", add)
    return c


def exec_tool(endpoint: str, args: dict, corr: dict) -> str:
    try:
        c = make_client(endpoint, args.get("service", "s3"), corr)
        op = args["operation"]
        if op not in c.meta.method_to_api_mapping:
            return f"ERROR: UnknownOperation: {op} is not an operation of {args.get('service')}"
        out = getattr(c, op)(**(args.get("params") or {}))
        out.pop("ResponseMetadata", None)
        if "Body" in out:
            out["Body"] = out["Body"].read().decode(errors="replace")
        return json.dumps(out, default=str)[:6000]
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"[:2000]


def is_malformed(res: str) -> bool:
    return res.startswith("ERROR: ") and res[7:].split(":")[0] in MALFORMED_ERRS


def run_agent(oai, endpoint: str, task: str, model: str, provider: str | None) -> dict:
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": task}]
    calls, malformed, turn = 0, 0, 0
    usage = {"prompt": 0, "completion": 0, "cost": 0.0}
    meta = {"provider": None, "model": None}
    run_end, err = "final_answer", None
    extra = {"usage": {"include": True}}
    if provider:
        extra["provider"] = {"order": [provider], "allow_fallbacks": False}
    while True:
        turn += 1
        try:
            r = oai.chat.completions.create(model=model, messages=msgs, tools=[TOOL], extra_body=extra)
        except Exception as e:
            run_end, err = "error", f"{type(e).__name__}: {e}"[:500]
            break
        u = r.usage
        usage["prompt"] += u.prompt_tokens
        usage["completion"] += u.completion_tokens
        usage["cost"] += float(getattr(u, "cost", 0) or (u.model_extra or {}).get("cost", 0) or 0)
        meta["provider"] = getattr(r, "provider", None) or (r.model_extra or {}).get("provider")
        meta["model"] = r.model
        m = r.choices[0].message
        msgs.append(m.model_dump(exclude_none=True))
        if not m.tool_calls:
            break
        for tc in m.tool_calls:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = None
            if not isinstance(args, dict) or "operation" not in args:
                res, malformed = "ERROR: JSONDecodeError: malformed tool arguments", malformed + 1
            elif calls >= MAX_CALLS:
                res = "ERROR: tool call budget exhausted"
            else:
                calls += 1
                res = exec_tool(endpoint, args, {"X-Harness-Turn": turn, "X-Harness-Tool": tc.function.name,
                                                 "X-Harness-Call": tc.id})
                malformed += is_malformed(res)
            msgs.append({"role": "tool", "tool_call_id": tc.id, "content": res})
        if calls >= MAX_CALLS:
            run_end = "step_cap"  # cap hit: run ends normally, oracle checks state now
            break
    return {"messages": msgs, "n_calls": calls, "malformed": malformed, "usage": usage, "run_end": run_end,
            "error": err, **meta}
