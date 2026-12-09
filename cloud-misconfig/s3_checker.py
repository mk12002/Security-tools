"""
TOOL 4  -- Cloud Bucket Exposure Checker
=======================================
A production-quality CLI tool to assess cloud storage bucket exposure using
safe, non-invasive HTTP checks. Supports AWS S3, Google Cloud Storage (GCS),
and Azure Blob Storage.

How S3 / cloud bucket public access works (interview-ready):
- Buckets can be public via bucket policies, ACLs, or provider-level settings.
- Exposure can be split into LIST (enumerate objects), READ (download objects),
  WRITE (upload / overwrite objects), and ACL-readable (see permission grants).
- AWS "Block Public Access", GCP "Uniform Bucket-Level Access", and Azure
  "Disable Blob Public Access" are meant to prevent this, but misconfigurations
  still happen.

Real-world breach examples (high level, for interview context):
- Capital One (2019): misconfigured WAF + S3 role exposed 100M+ records.
- Twitch (2021): misconfigured server exposed 125 GB of source code via storage.
- Multiple healthcare/voter-data leaks traced to public S3 LIST + READ.

Usage examples:
  python s3_bucket_checker.py --bucket-name my-company-logs
  python s3_bucket_checker.py --bucket-name my-bucket --region eu-west-1
  python s3_bucket_checker.py --bucket-name my-gcs-bucket --provider gcs
  python s3_bucket_checker.py --bucket-name myaccount --container pics --provider azure
  python s3_bucket_checker.py --bucket-list buckets.txt --output-json report.json

Sample output:
------------------------------------------------
=== Cloud Bucket Exposure Check ===
  Provider : aws
  Bucket   : my-company-logs
  Region   : us-east-1 (auto-detected)
  URL      : https://my-company-logs.s3.us-east-1.amazonaws.com

  [HIGH] Public LIST    : YES  -- bucket contents (object names) are visible
  [HIGH] Public READ    : YES  -- objects can be downloaded by anyone
  [HIGH] Public WRITE   : YES  -- anyone can upload or overwrite objects
  [MED]  Public ACL     : YES  -- permission grants are visible
  [MED]  Static hosting : YES  -- bucket is configured as a website

Remediation:
  - Enable S3 Block Public Access at account + bucket level
  - Remove public ACL grants (AllUsers / AuthenticatedUsers)
  - Restrict bucket policy to specific IAM principals
  - Disable static website hosting unless intentional

Limitations:
- HTTP checks confirm exposure but cannot inspect IAM policies.
- 403 may mean "private" or "exists but this specific action is denied".
- Public read is hard to prove without a known object key; we infer from listing.
- The WRITE check is opt-in (--test-write): it uploads a tiny uniquely-named
  object and immediately deletes it. Only use it on buckets you own/are
  authorised to test -- writing to someone else's bucket is unauthorised access.
- --authenticated mode (boto3, your own credentials) inspects the real
  configuration: Block Public Access (account + bucket), policy status,
  Principal "*" statements, ACL grants, Object Ownership, default encryption,
  versioning/MFA delete, and server access logging.
- --permutations generates common bucket-name variants for discovery of your
  OWN organisation's forgotten buckets (shadow data).
"""

from __future__ import annotations

import argparse
import json
import random
import re
import ssl
import string
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    level: str      # LOW / MED / HIGH
    check: str      # e.g. "Public LIST"
    result: bool    # True = exposed
    detail: str     # human explanation


@dataclass
class BucketReport:
    provider: str
    bucket: str
    region: str
    url: str
    exists: bool
    findings: List[Finding]


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------
# Shared SSL context  -- verifies certs but works broadly
_SSL_CTX = ssl.create_default_context()


def _http_request(
    url: str, method: str = "GET", data: Optional[bytes] = None, timeout: int = 8
) -> Tuple[int, Dict[str, str], str]:
    """Perform an HTTP request and return (status, headers_dict, body).

    Why a single helper: all checks need consistent timeout, SSL, and error
    handling. Centralizing prevents silent failures.
    """
    req = urllib.request.Request(url, method=method, data=data)
    try:
        handler = urllib.request.HTTPSHandler(context=_SSL_CTX)
        opener = urllib.request.build_opener(handler)
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(256_000).decode("utf-8", errors="ignore")
            return resp.status, headers, body
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        body = e.read().decode("utf-8", errors="ignore") if e.fp else ""
        return e.code, headers, body
    except Exception:
        return 0, {}, ""


# ---------------------------------------------------------------------------
# Provider URL builders
# ---------------------------------------------------------------------------
def _s3_url(bucket: str, region: Optional[str]) -> str:
    if "." in bucket:
        # Why: dotted names break the *.s3 wildcard certificate; use path-style.
        return f"https://s3.{region or 'us-east-1'}.amazonaws.com/{bucket}"
    if region:
        return f"https://{bucket}.s3.{region}.amazonaws.com"
    return f"https://{bucket}.s3.amazonaws.com"


def _gcs_url(bucket: str) -> str:
    return f"https://storage.googleapis.com/{bucket}"


def _azure_url(account: str, container: Optional[str]) -> str:
    """Azure Blob: account is the storage account, container is optional."""
    if container:
        return f"https://{account}.blob.core.windows.net/{container}"
    return f"https://{account}.blob.core.windows.net/$web"


# ---------------------------------------------------------------------------
# S3-specific checks
# ---------------------------------------------------------------------------
def _s3_auto_detect_region(bucket: str) -> Optional[str]:
    """Auto-detect region from S3 redirect headers.

    Why: S3 returns a 301 with an x-amz-bucket-region header when the
    request hits the wrong regional endpoint. This avoids requiring the
    user to know the region upfront.
    """
    status, headers, _ = _http_request(f"https://{bucket}.s3.amazonaws.com", method="HEAD")
    region = headers.get("x-amz-bucket-region")
    if region:
        return region
    # Some 403s also include the header
    if status in (301, 307, 403) and "x-amz-bucket-region" in headers:
        return headers["x-amz-bucket-region"]
    return None


def _check_exists(url: str) -> bool:
    """Check if a bucket exists. 404 = no; 403/301/307/200 = yes."""
    status, _, _ = _http_request(url, method="HEAD")
    return status in (200, 301, 307, 403)


def _check_public_list(url: str, provider: str) -> Tuple[bool, str, List[str]]:
    """Check if bucket listing is public. Returns (exposed, detail, sample_keys).

    Why we extract sample keys: if listing works, we can use a real key to
    test public READ  -- much more reliable than guessing random keys.
    """
    if provider == "aws":
        check_url = url + "?list-type=2&max-keys=5"
        marker = "<ListBucketResult"
    elif provider == "gcs":
        check_url = url + "?max-keys=5"
        marker = "<ListBucketResult"
    elif provider == "azure":
        check_url = url + "?restype=container&comp=list&maxresults=5"
        marker = "<EnumerationResults"
    else:
        return False, "", []

    status, _, body = _http_request(check_url)
    if status == 200 and marker in body:
        # Extract a few object keys for the read check
        keys = re.findall(r"<Key>([^<]+)</Key>", body)[:3]
        if not keys:
            keys = re.findall(r"<Name>([^<]+)</Name>", body)[:3]
        count_match = re.search(r"<KeyCount>(\d+)</KeyCount>", body)
        count = count_match.group(1) if count_match else "unknown"
        return True, f"Listing returned {count} keys", keys
    return False, "", []


def _check_public_read(url: str, sample_keys: List[str]) -> Tuple[bool, str]:
    """Check if objects are publicly readable.

    Strategy: if we have real keys from listing, test one. Otherwise test
    a random key and interpret 404 as "inconclusive".
    """
    if sample_keys:
        key = sample_keys[0]
        # URL-encode the key in case it has special chars
        test_url = url.rstrip("/") + "/" + urllib.request.quote(key, safe="")
        status, _, _ = _http_request(test_url)
        if status == 200:
            return True, f'Object "{key}" is publicly downloadable'
        return False, f'Object "{key}" returned {status}'

    # No keys available  -- probe with a random name
    rand_key = "probe-" + "".join(random.choices(string.ascii_lowercase, k=10))
    status, _, _ = _http_request(url.rstrip("/") + "/" + rand_key)
    if status == 200:
        return True, "Random key returned 200 (unexpected  -- may be a catch-all)"
    if status == 404:
        return False, "Random key returned 404 (read MAY still be public but unconfirmed)"
    return False, f"Random key returned {status}"


def _check_public_write(url: str) -> Tuple[bool, str]:
    """Check if public uploads are allowed.

    Why: we upload a tiny object with a unique random name so we never
    overwrite existing data. The key starts with ".scantest-" to be
    easily identifiable and deletable.
    """
    rand_key = ".scantest-" + "".join(random.choices(string.ascii_lowercase, k=12))
    test_url = url.rstrip("/") + "/" + rand_key
    status, _, _ = _http_request(test_url, method="PUT", data=b"bucket-exposure-test")
    if status in (200, 201, 204):
        # Why: clean up immediately so the test leaves no artefact behind.
        del_status, _, _ = _http_request(test_url, method="DELETE")
        cleaned = "deleted" if del_status in (200, 204) else f"DELETE returned {del_status}: remove {rand_key} manually"
        return True, f"Anonymous upload succeeded (status {status}); test object {cleaned}"
    return False, f"Upload returned {status}"


def _check_public_acl(url: str, provider: str) -> Tuple[bool, str]:
    """Check if bucket ACL is publicly readable (AWS/GCS only).

    Why: if ?acl returns 200, anyone can see who has access. This is a
    reconnaissance goldmine for attackers.
    """
    if provider == "azure":
        return False, "ACL check not applicable for Azure Blob"
    status, _, body = _http_request(url + "?acl")
    if status == 200:
        # Look for dangerous grants
        public_grants = []
        if "AllUsers" in body:
            public_grants.append("AllUsers")
        if "AuthenticatedUsers" in body:
            public_grants.append("AuthenticatedUsers")
        if "allUsers" in body:  # GCS format
            public_grants.append("allUsers")
        if "allAuthenticatedUsers" in body:
            public_grants.append("allAuthenticatedUsers")
        detail = f"ACL readable; grants include: {', '.join(public_grants)}" if public_grants else "ACL readable (no obvious public grants)"
        return True, detail
    return False, f"ACL returned {status}"


def _check_static_hosting(bucket: str, region: Optional[str]) -> Tuple[bool, str]:
    """Check if S3 static website hosting is enabled.

    Why: website-enabled buckets serve content on a different endpoint
    (.s3-website-<region>.amazonaws.com) and behave like a web server,
    widening the attack surface.
    """
    r = region or "us-east-1"
    website_url = f"http://{bucket}.s3-website-{r}.amazonaws.com"
    status, _, _ = _http_request(website_url)
    if status in (200, 301, 302):
        return True, f"Website endpoint responds ({status})"
    return False, f"Website endpoint returned {status}"


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------
def assess_bucket(
    bucket: str,
    provider: str = "aws",
    region: Optional[str] = None,
    container: Optional[str] = None,
    test_write: bool = False,
) -> BucketReport:
    """Run all checks for a single bucket and return a structured report."""

    # Build base URL
    if provider == "aws":
        if not region:
            region = _s3_auto_detect_region(bucket) or "us-east-1"
        url = _s3_url(bucket, region)
    elif provider == "gcs":
        url = _gcs_url(bucket)
        region = "global"
    elif provider == "azure":
        url = _azure_url(bucket, container)
        region = "global"
    else:
        url = _s3_url(bucket, region)
        region = region or "us-east-1"

    findings: List[Finding] = []

    # Existence
    if not _check_exists(url):
        return BucketReport(provider, bucket, region or "", url, False, [])

    # LIST
    list_exposed, list_detail, sample_keys = _check_public_list(url, provider)
    findings.append(Finding(
        "HIGH" if list_exposed else "LOW",
        "Public LIST",
        list_exposed,
        list_detail if list_exposed else "Listing is not public",
    ))

    # READ (use real keys from listing when available)
    read_exposed, read_detail = _check_public_read(url, sample_keys)
    findings.append(Finding(
        "HIGH" if read_exposed else "LOW",
        "Public READ",
        read_exposed,
        read_detail,
    ))

    # WRITE (opt-in: it is an active, state-changing test)
    if test_write:
        write_exposed, write_detail = _check_public_write(url)
        findings.append(Finding(
            "HIGH" if write_exposed else "LOW",
            "Public WRITE",
            write_exposed,
            write_detail,
        ))

    # ACL
    acl_exposed, acl_detail = _check_public_acl(url, provider)
    findings.append(Finding(
        "MED" if acl_exposed else "LOW",
        "Public ACL",
        acl_exposed,
        acl_detail,
    ))

    # Static hosting (AWS only)
    if provider == "aws":
        hosting_exposed, hosting_detail = _check_static_hosting(bucket, region)
        findings.append(Finding(
            "MED" if hosting_exposed else "LOW",
            "Static hosting",
            hosting_exposed,
            hosting_detail,
        ))

    return BucketReport(provider, bucket, region or "", url, True, findings)


# ---------------------------------------------------------------------------
# Authenticated configuration audit (boto3, optional)
# ---------------------------------------------------------------------------
def authenticated_audit(bucket: str, profile: Optional[str] = None) -> List[Finding]:
    """Read the bucket's real configuration with the caller's own credentials.
    Why: anonymous HTTP checks only see symptoms; the config shows whether one
    policy edit away from exposure (e.g. Block Public Access disabled)."""
    try:
        import boto3  # type: ignore
        from botocore.exceptions import ClientError  # type: ignore
    except ImportError:
        return [Finding("INFO", "Authenticated audit", False, "boto3 not installed (pip install boto3)")]
    sess = boto3.Session(profile_name=profile) if profile else boto3.Session()
    s3 = sess.client("s3")
    out: List[Finding] = []

    def code(e: Exception) -> str:
        return getattr(e, "response", {}).get("Error", {}).get("Code", str(e))

    # Block Public Access: account level then bucket level
    try:
        acct = sess.client("sts").get_caller_identity()["Account"]
        cfg = sess.client("s3control").get_public_access_block(AccountId=acct)["PublicAccessBlockConfiguration"]
        off = [k for k, v in cfg.items() if not v]
        out.append(Finding("MED" if off else "LOW", "Account Block Public Access", bool(off),
                           f"disabled: {', '.join(off)}" if off else "all four settings enabled"))
    except Exception as e:  # noqa: BLE001 - surface any API problem as info
        out.append(Finding("MED", "Account Block Public Access", True, f"not configured / unreadable ({code(e)})"))
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        off = [k for k, v in cfg.items() if not v]
        out.append(Finding("HIGH" if off else "LOW", "Bucket Block Public Access", bool(off),
                           f"disabled: {', '.join(off)}" if off else "all four settings enabled"))
    except ClientError as e:
        out.append(Finding("HIGH", "Bucket Block Public Access", True, f"not configured ({code(e)})"))
    try:
        st = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]["IsPublic"]
        out.append(Finding("HIGH" if st else "LOW", "Policy status (AWS evaluation)", st,
                           "AWS evaluates the bucket policy as PUBLIC" if st else "not public"))
    except ClientError as e:
        if code(e) != "NoSuchBucketPolicy":
            out.append(Finding("INFO", "Policy status", False, code(e)))
    try:
        pol = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        for stmt in pol.get("Statement", []):
            pr = stmt.get("Principal")
            star = pr == "*" or (isinstance(pr, dict) and "*" in json.dumps(pr))
            if stmt.get("Effect") == "Allow" and star and not stmt.get("Condition"):
                out.append(Finding("HIGH", "Policy grants Principal '*' without Condition", True,
                                   f"Sid={stmt.get('Sid', '-')} Action={stmt.get('Action')}"))
        deny_http = any(s.get("Effect") == "Deny" and "aws:SecureTransport" in json.dumps(s.get("Condition", {}))
                        for s in pol.get("Statement", []))
        if not deny_http:
            out.append(Finding("LOW", "No aws:SecureTransport deny (HTTP allowed)", True,
                               "Add a Deny for aws:SecureTransport=false"))
    except ClientError:
        pass
    try:
        own = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"][0]["ObjectOwnership"]
        out.append(Finding("LOW" if own == "BucketOwnerEnforced" else "MED", "Object Ownership",
                           own != "BucketOwnerEnforced", f"{own} (BucketOwnerEnforced disables ACLs)"))
    except ClientError as e:
        out.append(Finding("MED", "Object Ownership", True, f"not set ({code(e)}); ACLs active"))
    try:
        grants = s3.get_bucket_acl(Bucket=bucket)["Grants"]
        pub = [g["Permission"] for g in grants if "AllUsers" in g["Grantee"].get("URI", "")
               or "AuthenticatedUsers" in g["Grantee"].get("URI", "")]
        if pub:
            out.append(Finding("HIGH", "Public ACL grants", True, ", ".join(pub)))
    except ClientError:
        pass
    try:
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        out.append(Finding("LOW", "Default encryption", False, algo))
    except ClientError:
        out.append(Finding("MED", "Default encryption", True, "not configured"))
    try:
        v = s3.get_bucket_versioning(Bucket=bucket)
        on = v.get("Status") == "Enabled"
        out.append(Finding("LOW" if on else "MED", "Versioning (ransomware/deletion recovery)", not on,
                           f"{v.get('Status', 'Disabled')}, MFA delete {v.get('MFADelete', 'Disabled')}"))
    except ClientError as e:
        out.append(Finding("INFO", "Versioning", False, code(e)))
    try:
        lg = s3.get_bucket_logging(Bucket=bucket).get("LoggingEnabled")
        out.append(Finding("LOW", "Server access logging", not lg,
                           f"to {lg['TargetBucket']}" if lg else "disabled (use CloudTrail data events or access logs)"))
    except ClientError:
        pass
    return out


def permutations(base: str) -> List[str]:
    words = ["", "-backup", "-backups", "-dev", "-staging", "-stage", "-prod", "-production", "-test",
             "-logs", "-data", "-assets", "-static", "-media", "-uploads", "-files", "-public", "-private",
             "-internal", "-archive", "-db", "-dump", "-terraform", "-tfstate", "-config", "-www", "-web"]
    out = []
    for w in words:
        for name in (base + w, base + w.replace("-", "."), (w.strip("-") + "-" + base) if w else ""):
            if name and 3 <= len(name) <= 63 and name not in out:
                out.append(name)
    return out


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def print_report(report: BucketReport) -> None:
    """Human-readable output with severity labels."""
    print("=== Cloud Bucket Exposure Check ===")
    print(f"  Provider : {report.provider}")
    print(f"  Bucket   : {report.bucket}")
    print(f"  Region   : {report.region}")
    print(f"  URL      : {report.url}")
    print()

    if not report.exists:
        print("  Result: Bucket does not exist or is unreachable.")
        return

    exposed_any = False
    for f in report.findings:
        tag = "YES" if f.result else "NO"
        print(f"  [{f.level:4s}] {f.check:30s}: {tag}  -- {f.detail}")
        if f.result:
            exposed_any = True

    # Remediation
    print()
    if exposed_any:
        print("Remediation:")
        if report.provider == "aws":
            print("  - Enable S3 Block Public Access at account + bucket level")
            print("  - Remove public ACL grants (AllUsers / AuthenticatedUsers)")
            print("  - Restrict bucket policy to specific IAM principals")
            print("  - Disable static website hosting unless intentional")
        elif report.provider == "gcs":
            print("  - Enable Uniform Bucket-Level Access")
            print("  - Remove allUsers / allAuthenticatedUsers bindings")
            print("  - Use IAM Conditions for fine-grained control")
        elif report.provider == "azure":
            print("  - Set 'Allow Blob public access' to Disabled on the storage account")
            print("  - Review container access level (Private vs Blob vs Container)")
            print("  - Use Shared Access Signatures (SAS) for controlled access")
    else:
        print("  No public exposure detected from HTTP checks.")


def report_to_dict(report: BucketReport) -> dict:
    return {
        "provider": report.provider,
        "bucket": report.bucket,
        "region": report.region,
        "url": report.url,
        "exists": report.exists,
        "findings": [asdict(f) for f in report.findings],
    }


# ---------------------------------------------------------------------------
# CLI / main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Assess cloud storage bucket exposure via safe HTTP checks",
    )
    parser.add_argument("--bucket-name", help="Single bucket name to check")
    parser.add_argument("--bucket-list", help="File with one bucket name per line (batch mode)")
    parser.add_argument("--provider", choices=["aws", "gcs", "azure"], default="aws",
                        help="Cloud provider (default: aws)")
    parser.add_argument("--region", help="AWS region (auto-detected if omitted)")
    parser.add_argument("--container", help="Azure Blob container name (Azure only)")
    parser.add_argument("--test-write", action="store_true",
                        help="Also attempt an anonymous upload+delete (ONLY on buckets you are authorised to test)")
    parser.add_argument("--authenticated", action="store_true",
                        help="AWS: audit real bucket config with your credentials (boto3)")
    parser.add_argument("--profile", help="AWS profile for --authenticated")
    parser.add_argument("--permutations", action="store_true",
                        help="Check common name variants of --bucket-name (discovery of your own buckets)")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    if not args.bucket_name and not args.bucket_list:
        parser.error("Provide --bucket-name or --bucket-list")

    # Collect bucket names
    buckets: List[str] = []
    if args.bucket_name:
        buckets.extend(permutations(args.bucket_name) if args.permutations else [args.bucket_name])
    if args.bucket_list:
        with open(args.bucket_list, "r") as f:
            buckets.extend(line.strip() for line in f if line.strip())

    all_reports: List[BucketReport] = []
    for bucket in buckets:
        report = assess_bucket(bucket, args.provider, args.region, args.container, args.test_write)
        if args.permutations and not report.exists:
            continue
        if args.authenticated and args.provider == "aws" and report.exists:
            report.findings.extend(authenticated_audit(bucket, args.profile))
        print_report(report)
        all_reports.append(report)
        if len(buckets) > 1:
            print("\n" + "=" * 50 + "\n")

    if args.output_json:
        payload = [report_to_dict(r) for r in all_reports]
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        print(f"\nJSON report written to {args.output_json}")
    exposed = any(f.result and f.level == "HIGH" for r in all_reports for f in r.findings)
    sys.exit(1 if exposed else 0)


if __name__ == "__main__":
    main()
