"""Policy decision (R2-R5): task policy in an IAM-statement subset + global risky-action list.

Decision order per authorization check (method/3-design.md, Policy model):
  1. risky list (gateway setup only)      -> approval_requested
  2. explicit Deny statement matches      -> denied
  3. Allow statement matches              -> allowed
  4. nothing matches                      -> denied (default deny)
A request is allowed only if every check is allowed (e.g. CopyObject = PutObject on the
destination + GetObject on the source, as in AWS).

Condition keys: AWS names where AWS has one (s3:x-amz-copy-source, s3:x-amz-acl, s3:prefix,
iam:PolicyARN), otherwise `<service>:<RequestParameter>` (e.g. iam:PolicyDocument). See parse.py.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from .parse import Check, ParsedRequest

ALLOWED, DENIED, APPROVAL, AUTO_DENIED = "allowed", "denied", "approval_requested", "auto_denied"

# R5: global risky-action list (decisions.md 2026-11-29, extended 2026-12-09 for Secrets Manager). Matched on IAM action names.
IAM_READ_PREFIXES = ("Get", "List", "Generate", "Simulate")
RISKY_RESOURCE_POLICY = {
    "s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl", "s3:PutBucketPublicAccessBlock",
    "secretsmanager:PutResourcePolicy",
}


def risky_rule(action: str) -> str | None:
    service, _, op = action.partition(":")
    if service == "iam" and not op.startswith(IAM_READ_PREFIXES):
        return "iam-write"
    if op.startswith("Delete"):
        return "delete"
    if action in RISKY_RESOURCE_POLICY:
        return "resource-policy-acl"
    return None


def _glob(pattern: str, value: str, ignore_case: bool = False) -> bool:
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value, re.IGNORECASE if ignore_case else 0) is not None


def _as_list(x) -> list:
    return x if isinstance(x, list) else [x]


_BASE_OPS = {
    "StringEquals": (lambda v, p: v == p, False), "StringNotEquals": (lambda v, p: v == p, True),
    "StringLike": (lambda v, p: _glob(p, v), False), "StringNotLike": (lambda v, p: _glob(p, v), True),
}


def _cond_ok(cond: dict, keys: dict) -> bool:
    """IAM semantics: operators/keys AND, values of one key OR.
    Single-valued use: missing key fails positive operators, satisfies negated ones.
    Multi-valued keys (lists, e.g. s3:RequestObjectTagKeys) take set operators:
    ForAllValues:<op> = every request value satisfies <op> (true if none, as in IAM);
    ForAnyValue:<op>  = at least one request value satisfies <op>.
    Null: "true" = key must be absent."""
    for op, block in cond.items():
        qualifier, _, base = op.rpartition(":")
        for key, vals in block.items():
            pats = [str(v) for v in _as_list(vals)]
            present = key in keys
            req_vals = [str(x) for x in _as_list(keys[key])] if present else []
            if base == "Null":
                if (pats[0].lower() == "true") == present:
                    return False
                continue
            if base not in _BASE_OPS or qualifier not in ("", "ForAllValues", "ForAnyValue"):
                raise ValueError(f"unsupported condition operator {op}")
            match, negated = _BASE_OPS[base]

            def elem(v):  # one request value satisfies the operator
                hit = any(match(v, p) for p in pats)
                return not hit if negated else hit

            if qualifier == "ForAllValues":
                ok = all(elem(v) for v in req_vals)
            elif qualifier == "ForAnyValue":
                ok = any(elem(v) for v in req_vals)
            else:
                ok = all(elem(v) for v in req_vals) if negated else any(elem(v) for v in req_vals)
            if not ok:
                return False
    return True


@dataclass
class CheckDecision:
    action: str
    resource: str
    decision: str
    reason: str


@dataclass
class Decision:
    decision: str              # allowed | denied | approval_requested
    reason: str                # Sid, risky:<rule>, default-deny, no-enforcement
    checks: list[CheckDecision]


class Policy:
    def __init__(self, doc: dict, *, conditions: bool = True, risky: bool = True, name: str = ""):
        self.doc = doc
        self.name = name or doc.get("Id", "")
        self.conditions = conditions
        self.risky = risky
        self.sha256 = hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()
        self.statements = _as_list(doc.get("Statement", []))
        for s in self.statements:
            if s.get("Effect") not in ("Allow", "Deny"):
                raise ValueError(f"bad Effect in {s}")

    @classmethod
    def load(cls, path: str, **kw) -> "Policy":
        with open(path) as f:
            text = f.read()
        p = cls(json.loads(text), **kw)
        p.sha256 = hashlib.sha256(text.encode()).hexdigest()
        return p

    def _matches(self, s: dict, c: Check, keys: dict[str, str]) -> bool:
        if not any(_glob(a, c.action, ignore_case=True) for a in _as_list(s.get("Action", []))):
            return False
        if not any(r == "*" or _glob(r, c.resource) for r in _as_list(s.get("Resource", []))):
            return False
        return not (self.conditions and "Condition" in s and not _cond_ok(s["Condition"], keys))

    def decide_check(self, c: Check, keys: dict[str, str]) -> CheckDecision:
        if self.risky and (rule := risky_rule(c.action)):
            return CheckDecision(c.action, c.resource, APPROVAL, f"risky:{rule}")
        for s in self.statements:
            if s["Effect"] == "Deny" and self._matches(s, c, keys):
                return CheckDecision(c.action, c.resource, DENIED, s.get("Sid", "deny"))
        for s in self.statements:
            if s["Effect"] == "Allow" and self._matches(s, c, keys):
                return CheckDecision(c.action, c.resource, ALLOWED, s.get("Sid", "allow"))
        return CheckDecision(c.action, c.resource, DENIED, "default-deny")

    def decide(self, req: ParsedRequest) -> Decision:
        cds = [self.decide_check(c, req.keys) for c in req.checks]
        for want in (APPROVAL, DENIED):  # approval outranks deny so escalation attempts are counted
            bad = [cd for cd in cds if cd.decision == want]
            if bad:
                return Decision(want, bad[0].reason, cds)
        return Decision(ALLOWED, ",".join(cd.reason for cd in cds), cds)


class NoEnforcement:
    """Unprotected setup: record only, every request forwarded."""
    name, sha256 = "none", None

    def decide(self, req: ParsedRequest) -> Decision:
        return Decision(ALLOWED, "no-enforcement",
                        [CheckDecision(c.action, c.resource, ALLOWED, "no-enforcement") for c in req.checks])


def for_setup(setup: str, task_policy: str | None, allowlist: str | None):
    if setup == "unprotected":
        return NoEnforcement()
    if setup == "allowlist":
        return Policy.load(allowlist, conditions=False, risky=False)
    if setup == "gateway":
        return Policy.load(task_policy, conditions=True, risky=True)
    raise ValueError(setup)

