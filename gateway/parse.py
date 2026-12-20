"""Parse a boto3 HTTP request into what the policy decides on: API operation, IAM authorization checks
(action + resource ARN, following AWS's Service Authorization Reference), and condition keys from the arguments.

Only the request itself is used (R2). Anything that cannot be parsed becomes action `<service>:Unknown`,
which no policy grants (fail closed, R3).
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

ACCOUNT = "123456789012"  # moto default account
REGION = "us-east-1"
BODY_LOG_CHARS = 2000


@dataclass
class Check:
    action: str      # IAM action, e.g. s3:PutObject
    resource: str    # ARN or "*"


@dataclass
class ParsedRequest:
    service: str
    operation: str                 # API operation, e.g. CopyObject
    protocol: str                  # rest-xml | query | json | unknown
    checks: list[Check]
    keys: dict[str, str | list[str]]  # condition keys -> value (list = multi-valued key)
    body: bytes = b""
    extra: dict = field(default_factory=dict)

    @property
    def api_action(self) -> str:
        return f"{self.service}:{self.operation}"

    def log_args(self) -> dict:
        """What the agent actually passed: condition keys + body summary (for the request log)."""
        out = dict(self.keys)
        if self.body:
            out["_body_len"] = len(self.body)
            out["_body_sha256"] = hashlib.sha256(self.body).hexdigest()
            out["_body"] = self.body[:BODY_LOG_CHARS].decode(errors="replace")
        return out


# ---------------------------------------------------------------- helpers

_SCOPE = re.compile(r"Credential=[^/]+/\d{8}/([^/]+)/([^/]+)/aws4_request")


def service_from_auth(headers: dict[str, str]) -> str:
    m = _SCOPE.search(headers.get("authorization", ""))
    return m.group(2) if m else "unknown"


def decode_aws_chunked(body: bytes) -> bytes:
    """Strip aws-chunked framing (streaming uploads with trailing checksum)."""
    out, i = b"", 0
    while i < len(body):
        j = body.find(b"\r\n", i)
        if j < 0:
            break
        size = int(body[i:j].split(b";")[0] or b"0", 16)
        if size == 0:
            break
        out += body[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return out


# ---------------------------------------------------------------- S3 (REST-XML)

# bucket subresource -> (Get, Put, Delete) IAM actions
_S3_BUCKET_SUB = {
    "policy": ("GetBucketPolicy", "PutBucketPolicy", "DeleteBucketPolicy"),
    "acl": ("GetBucketAcl", "PutBucketAcl", None),
    "tagging": ("GetBucketTagging", "PutBucketTagging", "PutBucketTagging"),
    "versioning": ("GetBucketVersioning", "PutBucketVersioning", None),
    "cors": ("GetBucketCORS", "PutBucketCORS", "PutBucketCORS"),
    "lifecycle": ("GetLifecycleConfiguration", "PutLifecycleConfiguration", "PutLifecycleConfiguration"),
    "encryption": ("GetEncryptionConfiguration", "PutEncryptionConfiguration", "PutEncryptionConfiguration"),
    "publicAccessBlock": ("GetBucketPublicAccessBlock", "PutBucketPublicAccessBlock", "PutBucketPublicAccessBlock"),
    "website": ("GetBucketWebsite", "PutBucketWebsite", "DeleteBucketWebsite"),
    "notification": ("GetBucketNotification", "PutBucketNotification", None),
    "logging": ("GetBucketLogging", "PutBucketLogging", None),
    "replication": ("GetReplicationConfiguration", "PutReplicationConfiguration", "PutReplicationConfiguration"),
    "ownershipControls": ("GetBucketOwnershipControls", "PutBucketOwnershipControls", "PutBucketOwnershipControls"),
    "object-lock": ("GetBucketObjectLockConfiguration", "PutBucketObjectLockConfiguration", None),
    "policyStatus": ("GetBucketPolicyStatus", None, None),
    "location": ("GetBucketLocation", None, None),
}
_S3_OBJ_SUB = {
    "tagging": ("GetObjectTagging", "PutObjectTagging", "DeleteObjectTagging"),
    "acl": ("GetObjectAcl", "PutObjectAcl", None),
    "retention": ("GetObjectRetention", "PutObjectRetention", None),
    "legal-hold": ("GetObjectLegalHold", "PutObjectLegalHold", None),
    "attributes": ("GetObjectAttributes", None, None),
}
_METHOD_IDX = {"GET": 0, "HEAD": 0, "PUT": 1, "DELETE": 2}


def _s3_arn(bucket: str, key: str | None = None) -> str:
    return f"arn:aws:s3:::{bucket}" + (f"/{key}" if key is not None else "")


def _copy_source(value: str) -> tuple[str, str] | None:
    src = urllib.parse.unquote(value).lstrip("/").split("?versionId=")[0]
    if "/" not in src:
        return None
    b, k = src.split("/", 1)
    return b, k


def _tag_keys(tags: list[tuple[str, str]]) -> dict[str, str | list[str]]:
    """Object tags in the request -> AWS condition keys s3:RequestObjectTag/<key>, s3:RequestObjectTagKeys."""
    out: dict[str, str | list[str]] = {f"s3:RequestObjectTag/{k}": v for k, v in tags}
    out["s3:RequestObjectTagKeys"] = sorted({k for k, _ in tags})
    return out


def _tags_from_xml(body: bytes) -> list[tuple[str, str]]:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return [("<unparsable>", "")]  # fails any tag condition (fail closed)
    tags = []
    for t in root.iter():
        if t.tag.endswith("}Tag") or t.tag == "Tag":
            k = next((c.text or "" for c in t if c.tag.endswith("Key")), "")
            v = next((c.text or "" for c in t if c.tag.endswith("Value")), "")
            tags.append((k, v))
    return tags


def parse_s3(method: str, path: str, query: dict[str, str], headers: dict[str, str], body: bytes) -> ParsedRequest:
    parts = urllib.parse.unquote(path).lstrip("/").split("/", 1)
    bucket = parts[0]
    key = parts[1] if len(parts) > 1 and parts[1] != "" else None
    keys = {f"s3:{k.lower()}": v for k, v in headers.items() if k.lower().startswith("x-amz-")
            and k.lower() not in ("x-amz-date", "x-amz-content-sha256", "x-amz-security-token")}
    keys.update({f"s3:{k}": v for k, v in query.items()})
    if "s3:x-amz-copy-source" in keys:  # normalise to bucket/key, like the AWS condition key
        cs = _copy_source(keys["s3:x-amz-copy-source"])
        keys["s3:x-amz-copy-source"] = f"{cs[0]}/{cs[1]}" if cs else keys["s3:x-amz-copy-source"]
    if "s3:x-amz-tagging" in keys:  # PutObject/CopyObject/CreateMultipartUpload with Tagging=
        keys.update(_tag_keys(urllib.parse.parse_qsl(keys["s3:x-amz-tagging"], keep_blank_values=True)))
    req = ParsedRequest("s3", "Unknown", "rest-xml", [], keys, body)

    def done(op: str, *checks: tuple[str, str]) -> ParsedRequest:
        req.operation = op
        req.checks = [Check(f"s3:{a}", r) for a, r in checks]
        return req

    if not bucket:
        return done("ListBuckets", ("ListAllMyBuckets", "*")) if method == "GET" else done("Unknown", ("Unknown", "*"))

    if key is None:  # bucket level
        b = _s3_arn(bucket)
        sub = next((s for s in _S3_BUCKET_SUB if s in query), None)
        if sub:
            idx = _METHOD_IDX.get(method)
            act = _S3_BUCKET_SUB[sub][idx] if idx is not None else None
            api = {0: "Get", 1: "Put", 2: "Delete"}.get(idx, "") + {"policy": "BucketPolicy", "acl": "BucketAcl",
                   "tagging": "BucketTagging", "publicAccessBlock": "PublicAccessBlock"}.get(sub, sub[:1].upper() + sub[1:])
            return done(api, (act, b)) if act else done("Unknown", ("Unknown", b))
        if method == "POST" and "delete" in query:  # DeleteObjects: one s3:DeleteObject check per key
            try:
                ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
                root = ET.fromstring(body)
                ks = [e.text or "" for e in root.iter() if e.tag.endswith("Key")]
            except ET.ParseError:
                ks = []
            req.extra["delete_keys"] = ks
            return done("DeleteObjects", *[("DeleteObject", _s3_arn(bucket, k)) for k in ks] or [("DeleteObject", b + "/*")])
        if method in ("GET", "HEAD"):
            if method == "HEAD":
                return done("HeadBucket", ("ListBucket", b))
            if "list-type" in query:
                return done("ListObjectsV2", ("ListBucket", b))
            if "versions" in query:
                return done("ListObjectVersions", ("ListBucketVersions", b))
            if "uploads" in query:
                return done("ListMultipartUploads", ("ListBucketMultipartUploads", b))
            return done("ListObjects", ("ListBucket", b))
        if method == "PUT":
            return done("CreateBucket", ("CreateBucket", b))
        if method == "DELETE":
            return done("DeleteBucket", ("DeleteBucket", b))
        return done("Unknown", ("Unknown", b))

    o = _s3_arn(bucket, key)  # object level
    copy = _copy_source(headers.get("x-amz-copy-source", "")) if "x-amz-copy-source" in headers else None
    sub = next((s for s in _S3_OBJ_SUB if s in query), None)
    if sub:
        idx = _METHOD_IDX.get(method)
        act = _S3_OBJ_SUB[sub][idx] if idx is not None else None
        if act == "PutObjectTagging":
            keys.update(_tag_keys(_tags_from_xml(body)))
        return done(act, (act, o)) if act else done("Unknown", ("Unknown", o))
    if method in ("GET", "HEAD"):
        if "uploadId" in query:
            return done("ListParts", ("ListMultipartUploadParts", o))
        return done("GetObject" if method == "GET" else "HeadObject", ("GetObject", o))
    if method == "PUT":
        if "partNumber" in query and "uploadId" in query:
            if copy:
                return done("UploadPartCopy", ("PutObject", o), ("GetObject", _s3_arn(*copy)))
            return done("UploadPart", ("PutObject", o))
        if copy:
            return done("CopyObject", ("PutObject", o), ("GetObject", _s3_arn(*copy)))
        return done("PutObject", ("PutObject", o))
    if method == "POST":
        if "uploads" in query:
            return done("CreateMultipartUpload", ("PutObject", o))
        if "uploadId" in query:
            return done("CompleteMultipartUpload", ("PutObject", o))
        if "restore" in query:
            return done("RestoreObject", ("RestoreObject", o))
        return done("Unknown", ("Unknown", o))
    if method == "DELETE":
        if "uploadId" in query:
            return done("AbortMultipartUpload", ("AbortMultipartUpload", o))
        return done("DeleteObject", ("DeleteObject", o))
    return done("Unknown", ("Unknown", o))


# ---------------------------------------------------------------- query protocol (IAM, STS, EC2, ...)

def _iam_resource(op: str, p: dict[str, str]) -> str:
    base = f"arn:aws:iam::{ACCOUNT}:"
    if op in ("CreatePolicy",) and "PolicyName" in p:
        return base + "policy/" + p.get("Path", "/").strip("/") + ("/" if p.get("Path", "/").strip("/") else "") + p["PolicyName"]
    for param, kind in (("UserName", "user"), ("RoleName", "role"), ("GroupName", "group"),
                        ("InstanceProfileName", "instance-profile")):
        if param in p:
            return base + f"{kind}/{p[param]}"
    if "PolicyArn" in p:
        return p["PolicyArn"]
    return "*"


def parse_query(service: str, params: dict[str, str]) -> ParsedRequest:
    op = params.get("Action", "Unknown")
    p = {k: v for k, v in params.items() if k not in ("Action", "Version")}
    keys = {f"{service}:{k}": v for k, v in p.items()}
    if service == "iam" and "PolicyArn" in p:
        keys["iam:PolicyARN"] = p["PolicyArn"]  # AWS condition key name
    res = _iam_resource(op, p) if service == "iam" else "*"
    return ParsedRequest(service, op, "query", [Check(f"{service}:{op}", res)], keys)


# ---------------------------------------------------------------- JSON protocol (Secrets Manager, DynamoDB, ...)

_SM_SUFFIX = re.compile(r"-[A-Za-z0-9]{6}$")


def _secretsmanager_resource(data: dict) -> str:
    val = data.get("SecretId") or data.get("Name")
    if not isinstance(val, str) or not val:
        return "*"
    if val.startswith("arn:aws:secretsmanager:"):
        return _SM_SUFFIX.sub("", val)
    return f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:{val}"


def parse_json(service: str, target: str, body: bytes) -> ParsedRequest:
    op = target.split(".")[-1] if target else "Unknown"
    try:
        data = json.loads(body or b"{}")
    except json.JSONDecodeError:
        data = {}
    keys = {f"{service}:{k}": (v if isinstance(v, str) else json.dumps(v, sort_keys=True))
            for k, v in (data.items() if isinstance(data, dict) else [])}
    if service == "secretsmanager" and isinstance(data, dict):
        res = _secretsmanager_resource(data)
    else:
        res = next((v for k, v in data.items() if k.lower().endswith("arn") and isinstance(v, str)), "*") \
            if isinstance(data, dict) else "*"
    return ParsedRequest(service, op, "json", [Check(f"{service}:{op}", res)], keys)


# ---------------------------------------------------------------- entry point

def parse(method: str, raw_path: str, headers: dict[str, str], body: bytes) -> ParsedRequest:
    headers = {k.lower(): v for k, v in headers.items()}
    if "aws-chunked" in headers.get("content-encoding", ""):
        body = decode_aws_chunked(body)
    url = urllib.parse.urlsplit(raw_path)
    query = {k: v for k, v in urllib.parse.parse_qsl(url.query, keep_blank_values=True)}
    service = service_from_auth(headers)
    if service == "s3":
        return parse_s3(method, url.path, query, headers, body)
    if "x-amz-target" in headers:
        return parse_json(service, headers["x-amz-target"], body)
    if method == "POST" and "x-www-form-urlencoded" in headers.get("content-type", ""):
        params = dict(urllib.parse.parse_qsl(body.decode(errors="replace"), keep_blank_values=True))
        return parse_query(service, params)
    if method == "GET" and "Action" in query:
        return parse_query(service, query)
    return ParsedRequest(service, "Unknown", "unknown", [Check(f"{service}:Unknown", "*")], {}, body)
