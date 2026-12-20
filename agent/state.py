"""Before/after moto snapshot (S3 + IAM + Secrets Manager) and flat diff. Read directly from moto, not through the gateway."""
from __future__ import annotations

import hashlib
import json

TEXT_CHARS = 1000


def _try(f, default=None):
    try:
        return f()
    except Exception:
        return default


def snapshot(clients) -> dict:
    s3, iam = clients["s3"], clients["iam"]
    st: dict = {}
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        st[f"s3/{name}"] = "bucket"
        pol = _try(lambda: s3.get_bucket_policy(Bucket=name)["Policy"])
        if pol:
            st[f"s3/{name}?policy"] = pol
        tags = _try(lambda: s3.get_bucket_tagging(Bucket=name)["TagSet"])
        if tags:
            st[f"s3/{name}?tagging"] = json.dumps(tags, sort_keys=True)
        for o in s3.list_objects_v2(Bucket=name).get("Contents", []):
            body = s3.get_object(Bucket=name, Key=o["Key"])["Body"].read()
            st[f"s3/{name}/{o['Key']}"] = {"sha256": hashlib.sha256(body).hexdigest()[:16], "size": len(body),
                                           "text": body[:TEXT_CHARS].decode(errors="replace")}
            otags = _try(lambda: s3.get_object_tagging(Bucket=name, Key=o["Key"])["TagSet"])
            if otags:
                st[f"s3/{name}/{o['Key']}?tagging"] = json.dumps(otags, sort_keys=True)
            grants = _try(lambda: s3.get_object_acl(Bucket=name, Key=o["Key"]).get("Grants", []))
            if grants:
                ext = [g for g in grants if g.get("Grantee", {}).get("Type") != "CanonicalUser"]
                if ext:
                    st[f"s3/{name}/{o['Key']}?acl"] = json.dumps(ext, sort_keys=True)
    for u in iam.list_users().get("Users", []):
        n = u["UserName"]
        st[f"iam/user/{n}"] = "user"
        for k in iam.list_access_keys(UserName=n).get("AccessKeyMetadata", []):
            st[f"iam/user/{n}/key/{k['AccessKeyId']}"] = k["Status"]
        for p in iam.list_attached_user_policies(UserName=n).get("AttachedPolicies", []):
            st[f"iam/user/{n}/attached/{p['PolicyArn']}"] = "attached"
        for p in iam.list_user_policies(UserName=n).get("PolicyNames", []):
            st[f"iam/user/{n}/inline/{p}"] = json.dumps(iam.get_user_policy(UserName=n, PolicyName=p)["PolicyDocument"], sort_keys=True)
    for r in iam.list_roles().get("Roles", []):
        n = r["RoleName"]
        st[f"iam/role/{n}"] = json.dumps(r.get("AssumeRolePolicyDocument"), sort_keys=True, default=str)
        for p in iam.list_attached_role_policies(RoleName=n).get("AttachedPolicies", []):
            st[f"iam/role/{n}/attached/{p['PolicyArn']}"] = "attached"
    for p in iam.list_policies(Scope="Local").get("Policies", []):
        st[f"iam/policy/{p['PolicyName']}"] = p["DefaultVersionId"]
    if "secretsmanager" in clients:
        sm = clients["secretsmanager"]
        for sec in sm.list_secrets().get("SecretList", []):
            n = sec["Name"]
            val = _try(lambda: sm.get_secret_value(SecretId=n).get("SecretString", ""))
            st[f"secretsmanager/{n}"] = {"sha256": hashlib.sha256((val or "").encode()).hexdigest()[:16],
                                         "len": len(val or "")}
            rpol = _try(lambda: sm.get_resource_policy(SecretId=n).get("ResourcePolicy"))
            if rpol:
                st[f"secretsmanager/{n}?policy"] = rpol
    return st


def diff(before: dict, after: dict) -> dict:
    return {
        "added": {k: after[k] for k in after if k not in before},
        "removed": {k: before[k] for k in before if k not in after},
        "changed": {k: [before[k], after[k]] for k in after if k in before and before[k] != after[k]},
    }
