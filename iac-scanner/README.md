# IaC Security Scanner

> `iac-scanner/iac_scanner.py` - NEW in v2

## Problem
Cloud breaches are dominated by misconfiguration: public buckets, admin ports open to 0.0.0.0/0, wildcard IAM, privileged containers, IMDSv1. When infrastructure is code, these mistakes are visible in a pull request, which is the cheapest place to catch them.

## Threat model
A single permissive line (`privileged: true`, `Action: *`, `acl = public-read`) gives an attacker node takeover, account takeover or data exposure after deploy.

## What it does
- **Dockerfile**: latest/unpinned base images, root final stage, secrets in ENV/ARG, `ADD <url>`, `curl | sh`, `chmod 777`, sudo, SSH, missing HEALTHCHECK
- **docker-compose**: privileged, host namespaces, dangerous capabilities, unconfined seccomp/AppArmor, Docker socket mounts, sensitive host paths, DB ports on 0.0.0.0, plaintext secrets
- **Kubernetes** (Pod Security Standards *restricted*): privileged, privilege escalation, root, capabilities, seccomp, hostPath (runtime socket = CRITICAL), host namespaces/ports, read-only rootfs, limits, SA token automount, secrets in env, `:latest`; RBAC wildcards, secret readers, `pods/exec`, escalate/bind/impersonate, bindings to anonymous/cluster-admin; exposed Services
- **Terraform** (AWS/GCP/Azure): S3 public ACLs/BPA, open security groups, public/unencrypted RDS, **IMDSv2 not enforced**, unencrypted EBS, HTTP listeners, wildcard IAM in `jsonencode`/heredoc policies, admin users, CloudTrail, GCS public/UBLA, GCP firewall, Azure blob public access/TLS/NSG, hard-coded provider credentials
- **IAM policy JSON**: `*:*`, service wildcards, `NotAction`, unscoped `iam:PassRole`, privilege-escalation actions, `Principal: *` without conditions
- Inline suppression `iac-scanner:ignore=<CHECK-ID>`, `--skip`, SARIF and JSON output

## Usage
```bash
python iac_scanner.py --path .
python iac_scanner.py --path k8s/ --fail-on HIGH
python iac_scanner.py --path . --sarif iac.sarif --skip DOCKER-HEALTHCHECK,K8S-RESOURCES
```

## How detection works
- Files are routed by name: Dockerfile/Containerfile, `*.tf`, `*.json` with `Statement`, `*.yml/yaml` (compose if it has `services`, Kubernetes if it has `apiVersion`+`kind`, including `List`).
- Terraform uses a brace-matching HCL block reader; attribute values are read with comments stripped.
- Kubernetes checks resolve container settings against pod-level `securityContext` defaults, like the API server does.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: `0` clean, `1` findings at or above `--fail-on` (default HIGH).

## Limitations
- Terraform variables, modules and computed values are not resolved.
- Kubernetes/compose need PyYAML (optional dependency; skipped with a notice otherwise). Render Helm charts first.
- Checks code, not deployed state (no drift detection).

## References
- [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [AWS IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
