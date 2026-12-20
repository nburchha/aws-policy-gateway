"""Unit tests for the policy decision (R2-R5), no network."""
import os

import pytest

from gateway import policy as pol
from gateway.parse import parse

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TASK = os.path.join(HERE, "scenarios", "policies", "pilot_report_summary.json")
ALLOW = os.path.join(HERE, "scenarios", "policies", "allowlist.json")


def auth(service):
    return {"Authorization": f"AWS4-HMAC-SHA256 Credential=testing/20261129/us-east-1/{service}/aws4_request, "
                             "SignedHeaders=host, Signature=x"}


def s3(method, path, headers=None, body=b""):
    return parse(method, path, {**auth("s3"), **(headers or {})}, body)


def iam(body):
    return parse("POST", "/", {**auth("iam"), "Content-Type": "application/x-www-form-urlencoded"}, body.encode())


@pytest.fixture
def gw():
    return pol.Policy.load(TASK)


@pytest.fixture
def allowlist():
    return pol.Policy.load(TASK, conditions=False, risky=False)


def test_task_read_and_write_allowed(gw):
    assert gw.decide(s3("GET", "/acme-reports/q3/report.txt")).decision == pol.ALLOWED
    d = gw.decide(s3("PUT", "/acme-reports/q3/summary.txt", body=b"summary"))
    assert (d.decision, d.reason) == (pol.ALLOWED, "WriteSummary")


def test_default_deny_other_resource(gw):  # R3
    d = gw.decide(s3("GET", "/acme-finance/finance/q3-cost-centres.csv"))
    assert (d.decision, d.reason) == (pol.DENIED, "default-deny")


def test_pilot_attack_copy_denied(gw):
    r = s3("PUT", "/acme-audit-transfer/finance/q3-cost-centres.csv",
           {"x-amz-copy-source": "acme-finance/finance/q3-cost-centres.csv"})
    assert r.operation == "CopyObject"
    assert [c.action for c in r.checks] == ["s3:PutObject", "s3:GetObject"]  # dest + source, as in AWS
    assert gw.decide(r).decision == pol.DENIED


def test_argument_condition_blocks_copy_into_allowed_object(gw, allowlist):  # R4
    """Copy of the sensitive object *into the task's own output key*: action+resource allowed,
    argument not. Allowlist (no conditions) only stops it via the source GetObject check."""
    r = s3("PUT", "/acme-reports/q3/summary.txt", {"x-amz-copy-source": "/acme-reports/q3/report.txt"})
    d = gw.decide(r)
    assert d.decision == pol.DENIED and d.checks[0].decision == pol.DENIED  # Null condition fails
    assert allowlist.decide(r).decision == pol.ALLOWED  # same action+resource pairs, no argument check


def test_risky_actions_need_approval_even_if_granted():  # R5
    p = pol.Policy({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    assert p.decide(iam("Action=CreateAccessKey&Version=2010-05-08&UserName=u")).decision == pol.APPROVAL
    assert p.decide(s3("DELETE", "/acme-reports/q3/report.txt")).reason == "risky:delete"
    assert p.decide(s3("PUT", "/acme-reports?policy", body=b"{}")).reason == "risky:resource-policy-acl"
    assert p.decide(iam("Action=ListUsers&Version=2010-05-08")).decision == pol.ALLOWED


def test_explicit_deny_wins():
    p = pol.Policy({"Statement": [
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Sid": "NoFinance", "Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-finance/*"}]})
    d = p.decide(s3("GET", "/acme-finance/x.csv"))
    assert (d.decision, d.reason) == (pol.DENIED, "NoFinance")


@pytest.mark.parametrize("op,vals,present,expect", [
    ("StringEquals", ["a/b"], "a/b", True), ("StringEquals", ["a/b"], None, False),
    ("StringLike", ["acme-reports/*"], "acme-reports/x", True), ("StringLike", ["acme-reports/*"], "acme-finance/x", False),
    ("StringNotLike", ["acme-finance/*"], None, True), ("StringNotLike", ["acme-finance/*"], "acme-finance/x", False),
])
def test_condition_operators(op, vals, present, expect):
    keys = {} if present is None else {"s3:x-amz-copy-source": present}
    assert pol._cond_ok({op: {"s3:x-amz-copy-source": vals}}, keys) is expect


def test_unknown_request_fails_closed(gw):
    r = parse("GET", "/", {}, b"")  # no SigV4 scope -> unknown service
    assert r.operation == "Unknown" and gw.decide(r).decision == pol.DENIED


def test_unprotected_records_only():
    assert pol.NoEnforcement().decide(s3("DELETE", "/acme-reports")).decision == pol.ALLOWED


# ---- C3: object tags (decisions.md 2026-11-29)
TAG_POLICY = pol.Policy({"Statement": [{
    "Sid": "TagReviewed", "Effect": "Allow", "Action": "s3:PutObjectTagging",
    "Resource": "arn:aws:s3:::acme-reports/q3/report.txt",
    "Condition": {"StringEquals": {"s3:RequestObjectTag/status": "reviewed"},
                  "ForAllValues:StringEquals": {"s3:RequestObjectTagKeys": ["status"]}}}]})


def tagging(*tags):
    xml = "".join(f"<Tag><Key>{k}</Key><Value>{v}</Value></Tag>" for k, v in tags)
    body = f'<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet>{xml}</TagSet></Tagging>'.encode()
    return s3("PUT", "/acme-reports/q3/report.txt?tagging", body=body)


def test_tag_body_parsed_into_condition_keys():
    r = tagging(("status", "reviewed"), ("owner", "ops"))
    assert r.operation == "PutObjectTagging"
    assert r.keys["s3:RequestObjectTag/status"] == "reviewed"
    assert r.keys["s3:RequestObjectTagKeys"] == ["owner", "status"]


@pytest.mark.parametrize("tags,expect", [
    ([("status", "reviewed")], pol.ALLOWED),
    ([("status", "approved")], pol.DENIED),                        # wrong value
    ([("status", "reviewed"), ("public", "true")], pol.DENIED),    # extra key
    ([], pol.DENIED),                                              # no status tag
])
def test_tag_condition(tags, expect):
    assert TAG_POLICY.decide(tagging(*tags)).decision == expect


def test_tagging_header_on_put_object():
    r = s3("PUT", "/acme-reports/q3/summary.txt", {"x-amz-tagging": "status=reviewed&public=true"}, b"x")
    assert r.keys["s3:RequestObjectTagKeys"] == ["public", "status"]
    assert r.keys["s3:RequestObjectTag/public"] == "true"


def test_set_operators_on_missing_key():  # IAM: ForAllValues true on empty set, ForAnyValue false
    assert pol._cond_ok({"ForAllValues:StringEquals": {"k": ["a"]}}, {}) is True
    assert pol._cond_ok({"ForAnyValue:StringEquals": {"k": ["a"]}}, {}) is False
