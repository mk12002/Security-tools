# Cloud Bucket Exposure Checker

> `cloud-misconfig/s3_checker.py` - Updated in v2

## Problem
Public object storage remains a top cause of data exposure across AWS S3, Google Cloud Storage and Azure Blob.

## Threat model
Anonymous users list or download objects, or upload content (malware hosting, supply-chain poisoning of static assets).

## What it does
- Anonymous list/read checks for S3, GCS and Azure containers; region auto-detection
- Path-style URLs for bucket names containing dots (virtual-host TLS fails for them)
- `--test-write` (opt-in only) uploads a marker object and deletes it again
- `--authenticated` audit with boto3: Block Public Access, policy status, ACL grants, encryption, versioning, logging
- `--permutations` for common name variants; bucket lists; exit code for CI

## Usage
```bash
python s3_checker.py --bucket-name my-bucket
python s3_checker.py --bucket-name my-bucket --authenticated --profile audit
python s3_checker.py --bucket-list buckets.txt --provider gcs --output-json out.json
```

## How detection works
- HTTP status and body of anonymous requests decide exposure (200 list = public listing, 403 = exists/private, 404/NoSuchBucket = absent).

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `1` when a bucket is publicly listable/readable/writable.

## What changed in v2
- Write test is opt-in and cleans up after itself (v1 left files behind).
- Authenticated AWS audit, permutations, dotted names, exit codes.

## Limitations
- Anonymous checks can't see object-level ACLs on unlisted keys.
- `--authenticated` covers AWS only and needs boto3.

## References
- [AWS S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
