"""
Infrastructure-as-Code Security Scanner
=======================================
Static misconfiguration checks for the files that now define most
infrastructure: Dockerfiles, docker-compose, Kubernetes manifests,
Terraform (AWS/GCP/Azure) and AWS IAM policy documents.

Why this tool exists (security reasoning):
  Cloud breaches are dominated by misconfiguration, not zero-days: public
  buckets, 0.0.0.0/0 admin ports, wildcard IAM, privileged containers,
  IMDSv1. When infrastructure is code, these mistakes are visible in a
  pull request, so the cheapest place to catch them is before `apply`.
  The checks follow the Kubernetes Pod Security Standards (restricted
  profile), CIS Docker/Kubernetes benchmarks and AWS IAM privilege-
  escalation research.

Usage:
  python iac_scanner.py --path .                       # scan a repo
  python iac_scanner.py --path k8s/ --fail-on HIGH     # CI gate
  python iac_scanner.py --path . --sarif iac.sarif --output-json iac.json
  python iac_scanner.py --path . --skip DOCKER-HEALTHCHECK,K8S-RESOURCES

  Inline suppression: add "iac-scanner:ignore=<CHECK-ID>" in a comment on the
  offending line or anywhere in the resource block (Terraform) / document.

Limitations:
  - Terraform is parsed with a lightweight HCL block reader: variables,
    modules and computed values are not resolved, so "var.x" is not checked.
  - YAML parsing needs PyYAML (optional); without it Kubernetes and compose
    files are skipped with a notice.
  - Helm templates must be rendered first (helm template ... > out.yaml).
  - No runtime/drift view: it checks code, not what is actually deployed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import yaml  # type: ignore
except ImportError:  # optional dependency
    yaml = None

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass
class Finding:
    check_id: str
    severity: str
    file: str
    line: int
    resource: str
    message: str
    remediation: str


class Ctx:
    """Collects findings for one file, honouring inline ignores."""

    def __init__(self, path: str, text: str, skip: set):
        self.path = path
        self.text = text
        self.lines = text.splitlines()
        self.skip = skip
        self.findings: List[Finding] = []

    def add(self, cid: str, sev: str, line: int, resource: str, msg: str, fix: str,
            scope_text: str = "") -> None:
        if cid in self.skip:
            return
        marker = f"iac-scanner:ignore={cid}"
        line_txt = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        if marker in line_txt or (scope_text and marker in scope_text):
            return
        self.findings.append(Finding(cid, sev, self.path, line, resource, msg, fix))

    def line_of(self, needle: str, start: int = 0) -> int:
        idx = self.text.find(needle, start)
        return self.text.count("\n", 0, idx) + 1 if idx >= 0 else 1


SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|private[_-]?key"
                         r"|access[_-]?key|credential)")
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
                   27017: "MongoDB", 9200: "Elasticsearch", 2375: "Docker API",
                   2379: "etcd", 10250: "kubelet", 5601: "Kibana", 11211: "memcached",
                   1433: "MSSQL", 5984: "CouchDB", 9000: "admin UIs", 8080: "alt-HTTP"}

# ---------------------------------------------------------------------------
# Dockerfile
# ---------------------------------------------------------------------------


def scan_dockerfile(ctx: Ctx) -> None:
    # Join line continuations but keep the starting line number.
    instrs: List[Tuple[int, str, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(ctx.lines, 1):
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if not buf:
            start = i
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        parts = buf.split(None, 1)
        instrs.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        buf = ""

    stages = [i for i in instrs if i[0] and i[1] == "FROM"]
    last_from = stages[-1][0] if stages else 0
    user_final = None
    has_health = False
    for ln, op, arg in instrs:
        if op == "FROM":
            image = arg.split()[0]
            if image.lower() == "scratch" or image.startswith("$"):
                continue
            if "@sha256:" not in image:
                tag = image.rsplit(":", 1)[1] if ":" in image.split("/")[-1] else ""
                if tag in ("", "latest"):
                    ctx.add("DOCKER-LATEST", "MEDIUM", ln, image,
                            f"Base image '{image}' uses an implicit/latest tag",
                            "Pin a version tag and ideally a digest (image:1.2.3@sha256:...) so "
                            "builds are reproducible and a hijacked tag can't slip in.")
                else:
                    ctx.add("DOCKER-DIGEST", "LOW", ln, image,
                            "Base image not pinned by digest",
                            "Append @sha256:<digest>; tags are mutable.")
        elif op == "USER" and ln > last_from:
            user_final = arg.strip()
        elif op == "HEALTHCHECK":
            has_health = True
        elif op == "ADD" and re.search(r"https?://", arg):
            ctx.add("DOCKER-ADD-URL", "MEDIUM", ln, "ADD", "ADD fetches a remote URL without "
                    "integrity checking", "Use RUN curl with a checksum (sha256sum -c) or "
                    "ADD --checksum=sha256:...")
        elif op == "RUN":
            if re.search(r"(curl|wget)[^|;&]*\|\s*(ba|z)?sh\b", arg):
                ctx.add("DOCKER-CURL-PIPE-SH", "MEDIUM", ln, "RUN",
                        "Pipes a downloaded script straight into a shell",
                        "Download, verify a checksum/signature, then execute.")
            if re.search(r"\bchmod\s+(-R\s+)?777\b", arg):
                ctx.add("DOCKER-CHMOD-777", "MEDIUM", ln, "RUN", "World-writable permissions",
                        "Grant the minimum needed (e.g. 750 owned by the app user).")
            if re.search(r"\bsudo\b", arg):
                ctx.add("DOCKER-SUDO", "LOW", ln, "RUN", "sudo inside an image",
                        "Build steps already run as root; don't ship sudo to runtime.")
            if "apt-get install" in arg and "--no-install-recommends" not in arg:
                ctx.add("DOCKER-APT-RECOMMENDS", "LOW", ln, "RUN",
                        "apt-get install without --no-install-recommends",
                        "Smaller images mean less attack surface and fewer CVEs.")
        elif op in ("ENV", "ARG"):
            for m in re.finditer(r"([A-Za-z_][\w]*)\s*[= ]\s*(\"[^\"]*\"|'[^']*'|\S+)", arg):
                name, val = m.group(1), m.group(2).strip("\"'")
                if SECRET_NAME.search(name) and val and not val.startswith("$") and len(val) >= 4:
                    ctx.add("DOCKER-SECRET-ENV", "HIGH", ln, name,
                            f"{op} {name} bakes a secret into the image layers",
                            "Use BuildKit secrets (RUN --mount=type=secret) or inject at "
                            "runtime; image layers are readable by anyone who can pull.")
        elif op == "EXPOSE" and re.search(r"\b22\b", arg):
            ctx.add("DOCKER-SSH", "MEDIUM", ln, "EXPOSE 22", "Image exposes SSH",
                    "Use `docker exec`/`kubectl exec` instead of sshd in containers.")
    if stages:
        if user_final is None or user_final.split(":")[0] in ("root", "0"):
            ctx.add("DOCKER-ROOT", "HIGH", stages[-1][0], "USER",
                    "Final stage runs as root (no non-root USER)",
                    "Add `USER 10001` (or a named user) in the final stage; a container "
                    "breakout from root is far more damaging.")
        if not has_health:
            ctx.add("DOCKER-HEALTHCHECK", "LOW", stages[-1][0], "HEALTHCHECK",
                    "No HEALTHCHECK defined", "Add HEALTHCHECK so orchestrators can restart "
                    "a wedged container (ignore for Kubernetes, which uses probes).")


# ---------------------------------------------------------------------------
# Kubernetes
# ---------------------------------------------------------------------------

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job",
                  "CronJob", "ReplicationController"}
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH",
                  "NET_RAW", "BPF", "ALL", "SYS_RAWIO", "DAC_OVERRIDE"}


def _pod_spec(doc: dict) -> Optional[dict]:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    return ((spec.get("template") or {}).get("spec")) if kind in WORKLOAD_KINDS else None


def scan_k8s_doc(ctx: Ctx, doc: dict, base_line: int, doc_text: str) -> None:
    kind = doc.get("kind", "?")
    name = f"{kind}/{(doc.get('metadata') or {}).get('name', '?')}"
    add = lambda cid, sev, msg, fix, needle="": ctx.add(  # noqa: E731
        cid, sev, ctx.line_of(needle, ctx.text.find(doc_text)) if needle else base_line,
        name, msg, fix, doc_text)

    pod = _pod_spec(doc)
    if pod:
        for key, label in (("hostNetwork", "host network"), ("hostPID", "host PID namespace"),
                           ("hostIPC", "host IPC namespace")):
            if pod.get(key) is True:
                add("K8S-HOST-NS", "HIGH", f"Pod shares the {label}",
                    f"Remove {key}: true (forbidden by the baseline Pod Security Standard).",
                    key)
        for vol in pod.get("volumes") or []:
            hp = (vol or {}).get("hostPath")
            if hp:
                path = hp.get("path", "")
                sev = "CRITICAL" if path in ("/", "/var/run/docker.sock", "/run/containerd/"
                                             "containerd.sock", "/etc", "/proc", "/var/lib/kubelet") \
                    else "HIGH"
                add("K8S-HOSTPATH", sev, f"hostPath volume '{path}'",
                    "Use PVCs/emptyDir/projected volumes; hostPath to a runtime socket or / "
                    "is a direct node takeover.", "hostPath")
        if pod.get("automountServiceAccountToken") is not False:
            add("K8S-SA-TOKEN", "LOW", "Service-account token auto-mounted",
                "Set automountServiceAccountToken: false unless the pod calls the API server.")
        psc = pod.get("securityContext") or {}
        containers = (pod.get("containers") or []) + (pod.get("initContainers") or []) \
            + (pod.get("ephemeralContainers") or [])
        for c in containers:
            c = c or {}
            cname = c.get("name", "?")
            sc = c.get("securityContext") or {}
            eff = lambda k: sc.get(k, psc.get(k))  # noqa: E731
            img = c.get("image", "")
            if img and "@sha256:" not in img and (":" not in img.split("/")[-1]
                                                  or img.endswith(":latest")):
                add("K8S-LATEST", "MEDIUM", f"{cname}: image '{img}' is untagged/latest",
                    "Pin a version and digest; :latest makes rollbacks and audits impossible.",
                    img)
            if sc.get("privileged") is True:
                add("K8S-PRIVILEGED", "CRITICAL", f"{cname}: privileged container",
                    "Remove privileged: true; it disables nearly every isolation boundary.",
                    "privileged")
            if sc.get("allowPrivilegeEscalation") is not False:
                add("K8S-PRIV-ESC", "MEDIUM", f"{cname}: allowPrivilegeEscalation not false",
                    "Set allowPrivilegeEscalation: false (restricted PSS).")
            if eff("runAsNonRoot") is not True and not (eff("runAsUser") or 0) > 0:
                add("K8S-RUN-AS-ROOT", "HIGH", f"{cname}: may run as root",
                    "Set runAsNonRoot: true and a non-zero runAsUser.")
            if eff("runAsUser") == 0:
                add("K8S-UID0", "HIGH", f"{cname}: runAsUser: 0", "Use a non-zero UID.",
                    "runAsUser: 0")
            caps = sc.get("capabilities") or {}
            added = {str(x).upper() for x in caps.get("add") or []}
            bad = added & DANGEROUS_CAPS
            if bad:
                add("K8S-CAPS-ADD", "HIGH", f"{cname}: adds capabilities {sorted(bad)}",
                    "Drop these; only NET_BIND_SERVICE is allowed by restricted PSS.", "add:")
            if "ALL" not in {str(x).upper() for x in caps.get("drop") or []}:
                add("K8S-CAPS-DROP", "MEDIUM", f"{cname}: capabilities not dropped",
                    "Add capabilities: {drop: [ALL]}.")
            seccomp = (sc.get("seccompProfile") or psc.get("seccompProfile") or {}).get("type")
            if seccomp not in ("RuntimeDefault", "Localhost"):
                add("K8S-SECCOMP", "MEDIUM" if seccomp != "Unconfined" else "HIGH",
                    f"{cname}: seccomp profile is {seccomp or 'unset'}",
                    "Set seccompProfile: {type: RuntimeDefault}.")
            if sc.get("readOnlyRootFilesystem") is not True:
                add("K8S-RO-ROOTFS", "LOW", f"{cname}: writable root filesystem",
                    "Set readOnlyRootFilesystem: true and mount emptyDir where writes are needed.")
            res = c.get("resources") or {}
            if not (res.get("limits") or {}).get("memory"):
                add("K8S-RESOURCES", "LOW", f"{cname}: no memory limit",
                    "Set resources.limits.memory to contain noisy/compromised pods.")
            for env in c.get("env") or []:
                env = env or {}
                if SECRET_NAME.search(str(env.get("name", ""))) and "value" in env \
                        and str(env.get("value", "")).strip():
                    add("K8S-SECRET-ENV", "HIGH", f"{cname}: plaintext secret in env "
                        f"'{env.get('name')}'",
                        "Use valueFrom.secretKeyRef (and an external secret store).",
                        str(env.get("name")))
            for p in c.get("ports") or []:
                if (p or {}).get("hostPort"):
                    add("K8S-HOSTPORT", "MEDIUM", f"{cname}: hostPort {p['hostPort']}",
                        "Expose through a Service instead of binding the node port.", "hostPort")

    if kind in ("ClusterRole", "Role"):
        for rule in doc.get("rules") or []:
            rule = rule or {}
            verbs = set(rule.get("verbs") or [])
            res = set(rule.get("resources") or [])
            groups = set(rule.get("apiGroups") or [])
            if "*" in verbs and ("*" in res or "*" in groups):
                add("K8S-RBAC-WILDCARD", "CRITICAL", "RBAC rule grants * on *",
                    "Enumerate the exact verbs/resources needed.")
            if res & {"secrets", "*"} and verbs & {"get", "list", "watch", "*"}:
                add("K8S-RBAC-SECRETS", "HIGH", "Role can read Secrets",
                    "Scope to resourceNames or remove; list/watch exposes every secret.")
            if res & {"pods/exec", "pods/attach", "nodes/proxy"}:
                add("K8S-RBAC-EXEC", "HIGH", f"Role grants {sorted(res & {'pods/exec', 'pods/attach', 'nodes/proxy'})}",
                    "Exec into pods is code execution in every matched workload.")
            if verbs & {"escalate", "bind", "impersonate"}:
                add("K8S-RBAC-ESCALATE", "CRITICAL", f"Role grants {sorted(verbs & {'escalate', 'bind', 'impersonate'})}",
                    "These verbs allow self-granting arbitrary permissions.")
            if res & {"pods", "deployments", "daemonsets", "jobs", "cronjobs"} and \
                    verbs & {"create", "*"}:
                add("K8S-RBAC-CREATE-POD", "MEDIUM", "Role can create workloads",
                    "Workload creation can mount any SA token / hostPath in the namespace.")
    if kind in ("ClusterRoleBinding", "RoleBinding"):
        for subj in doc.get("subjects") or []:
            sname = (subj or {}).get("name", "")
            if sname in ("system:anonymous", "system:unauthenticated", "system:authenticated"):
                add("K8S-RBAC-PUBLIC", "CRITICAL", f"Binding grants a role to '{sname}'",
                    "Never bind roles to anonymous/all-authenticated groups.")
        if (doc.get("roleRef") or {}).get("name") == "cluster-admin":
            add("K8S-CLUSTER-ADMIN", "HIGH", "Binding to cluster-admin",
                "Grant a narrower role; cluster-admin is full control of the cluster.")
    if kind == "Service" and (doc.get("spec") or {}).get("type") in ("LoadBalancer", "NodePort"):
        if not (doc.get("spec") or {}).get("loadBalancerSourceRanges"):
            add("K8S-SVC-EXPOSED", "LOW",
                f"Service type {(doc.get('spec') or {}).get('type')} without source ranges",
                "Restrict with loadBalancerSourceRanges or front with an authenticated ingress.")


# ---------------------------------------------------------------------------
# docker-compose
# ---------------------------------------------------------------------------


def scan_compose(ctx: Ctx, doc: dict) -> None:
    for name, svc in (doc.get("services") or {}).items():
        svc = svc or {}
        ln = ctx.line_of(f"{name}:")
        res = f"service/{name}"
        if svc.get("privileged") is True:
            ctx.add("COMPOSE-PRIVILEGED", "CRITICAL", ln, res, "privileged: true",
                    "Remove privileged mode; grant specific capabilities if unavoidable.")
        for key in ("network_mode", "pid", "ipc"):
            if svc.get(key) == "host":
                ctx.add("COMPOSE-HOST-NS", "HIGH", ln, res, f"{key}: host",
                        "Use bridge networking / private namespaces.")
        bad = {str(c).upper() for c in svc.get("cap_add") or []} & DANGEROUS_CAPS
        if bad:
            ctx.add("COMPOSE-CAPS", "HIGH", ln, res, f"cap_add {sorted(bad)}",
                    "Drop dangerous capabilities; prefer cap_drop: [ALL].")
        for opt in svc.get("security_opt") or []:
            if "unconfined" in str(opt):
                ctx.add("COMPOSE-UNCONFINED", "HIGH", ln, res, f"security_opt {opt}",
                        "Keep the default seccomp/AppArmor profiles.")
        for vol in svc.get("volumes") or []:
            v = vol if isinstance(vol, str) else str((vol or {}).get("source", ""))
            if "docker.sock" in v or "containerd.sock" in v:
                ctx.add("COMPOSE-DOCKER-SOCK", "CRITICAL", ctx.line_of("docker.sock"), res,
                        "Container runtime socket mounted",
                        "Socket access = root on the host. Use a socket proxy with an "
                        "allowlist if truly required.")
            elif re.match(r"^/(?::|$)|^/etc[:/]|^/root[:/]", v):
                ctx.add("COMPOSE-HOST-MOUNT", "HIGH", ln, res, f"Sensitive host path mounted: {v}",
                        "Mount only the specific directory the service needs, read-only.")
        for p in svc.get("ports") or []:
            ps = str(p if not isinstance(p, dict) else p.get("published", ""))
            m = re.match(r"^(?:(\d+\.\d+\.\d+\.\d+):)?(\d+)(?::\d+)?", ps)
            if m and (m.group(1) in (None, "0.0.0.0")) and int(m.group(2)) in SENSITIVE_PORTS:
                ctx.add("COMPOSE-PORT-EXPOSED", "HIGH", ctx.line_of(ps), res,
                        f"{SENSITIVE_PORTS[int(m.group(2))]} port {m.group(2)} published on all "
                        "interfaces", "Bind to 127.0.0.1 or drop the mapping; Docker's iptables "
                        "rules bypass host firewalls such as ufw.")
        env = svc.get("environment") or {}
        items = env.items() if isinstance(env, dict) else \
            [tuple(str(e).split("=", 1)) if "=" in str(e) else (str(e), "") for e in env]
        for k, v in items:
            if SECRET_NAME.search(str(k)) and v and not str(v).startswith("$"):
                ctx.add("COMPOSE-SECRET-ENV", "HIGH", ctx.line_of(str(k)), res,
                        f"Plaintext secret in environment '{k}'",
                        "Use compose `secrets:` or an env file excluded from VCS.")


# ---------------------------------------------------------------------------
# Terraform (lightweight HCL reader)
# ---------------------------------------------------------------------------


def _hcl_blocks(text: str) -> Iterable[Tuple[str, str, str, int]]:
    """Yield (resource_type, name, body, line) for each resource/data block."""
    for m in re.finditer(r'^\s*resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{', text, re.M):
        depth, i, in_str = 1, m.end(), False
        while i < len(text) and depth:
            ch = text[i]
            if ch == '"' and text[i - 1] != "\\":
                in_str = not in_str
            elif not in_str:
                depth += ch == "{"
                depth -= ch == "}"
            i += 1
        yield m.group(1), m.group(2), text[m.end():i - 1], text.count("\n", 0, m.start()) + 1


def _attr(body: str, name: str) -> Optional[str]:
    # Quoted value, or a bare token stopping at whitespace/comment markers.
    m = re.search(rf'(?m)^\s*{name}\s*=\s*(?:"([^"\n]*)"|([^\s#/\n]+))', body)
    if not m:
        return None
    return (m.group(1) if m.group(1) is not None else m.group(2)).strip()


def scan_terraform(ctx: Ctx) -> None:
    text = ctx.text
    # Hard-coded provider credentials
    for m in re.finditer(r'(?m)^\s*(access_key|secret_key|client_secret|password)\s*=\s*"([^"$]{8,})"',
                         text):
        ctx.add("TF-HARDCODED-SECRET", "CRITICAL", text.count("\n", 0, m.start()) + 1,
                m.group(1), f"Hard-coded {m.group(1)}",
                "Use variables marked sensitive, a secrets manager, or OIDC federation.")
    for rtype, rname, body, ln in _hcl_blocks(text):
        res = f"{rtype}.{rname}"
        add = lambda cid, sev, msg, fix: ctx.add(cid, sev, ln, res, msg, fix, body)  # noqa: E731
        if rtype == "aws_s3_bucket_public_access_block":
            for k in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                      "restrict_public_buckets"):
                if _attr(body, k) == "false":
                    add("TF-S3-PUBLIC-BLOCK", "HIGH", f"{k} = false",
                        "Enable all four S3 Block Public Access settings.")
        if rtype in ("aws_s3_bucket", "aws_s3_bucket_acl") and \
                (_attr(body, "acl") or "") in ("public-read", "public-read-write",
                                               "authenticated-read"):
            add("TF-S3-PUBLIC-ACL", "CRITICAL", f"Bucket ACL {_attr(body, 'acl')}",
                "Use private ACLs and serve content via CloudFront with OAC.")
        if rtype in ("aws_security_group", "aws_security_group_rule",
                     "aws_vpc_security_group_ingress_rule"):
            ingress_bodies = re.findall(r"ingress\s*\{([^}]*)\}", body) or \
                ([body] if rtype != "aws_security_group" else [])
            for ib in ingress_bodies:
                if rtype == "aws_security_group_rule" and _attr(ib, "type") != "ingress":
                    continue
                if "0.0.0.0/0" in ib or "::/0" in ib:
                    fp = int(_attr(ib, "from_port") or 0) if (_attr(ib, "from_port") or "0").isdigit() else 0
                    tp = int(_attr(ib, "to_port") or fp) if (_attr(ib, "to_port") or "0").isdigit() else fp
                    proto = _attr(ib, "protocol") or _attr(ib, "ip_protocol") or ""
                    if proto == "-1" or (fp == 0 and tp in (0, 65535)):
                        add("TF-SG-ALL-OPEN", "CRITICAL", "Ingress from the internet on all ports",
                            "Allow only required ports from known CIDRs.")
                        continue
                    hit = [f"{p} ({n})" for p, n in SENSITIVE_PORTS.items() if fp <= p <= tp]
                    if hit:
                        add("TF-SG-ADMIN-OPEN", "HIGH", f"Internet ingress to {', '.join(hit)}",
                            "Restrict source CIDRs; use SSM Session Manager / a bastion / VPN.")
        if rtype in ("aws_db_instance", "aws_rds_cluster"):
            if _attr(body, "publicly_accessible") == "true":
                add("TF-RDS-PUBLIC", "HIGH", "Database is publicly accessible",
                    "Set publicly_accessible = false and use private subnets.")
            if _attr(body, "storage_encrypted") in (None, "false") and rtype == "aws_db_instance":
                add("TF-RDS-UNENCRYPTED", "MEDIUM", "Storage encryption not enabled",
                    "Set storage_encrypted = true (with a CMK kms_key_id if required).")
        if rtype in ("aws_instance", "aws_launch_template"):
            mo = re.search(r"metadata_options\s*\{([^}]*)\}", body)
            if not mo or _attr(mo.group(1), "http_tokens") != "required":
                add("TF-IMDSV1", "HIGH", "IMDSv2 not enforced (http_tokens != required)",
                    "Set metadata_options { http_tokens = \"required\" }; IMDSv1 is the classic "
                    "SSRF-to-credential-theft path.")
        if rtype == "aws_ebs_volume" and _attr(body, "encrypted") != "true":
            add("TF-EBS-UNENCRYPTED", "MEDIUM", "EBS volume not encrypted",
                "Set encrypted = true or enable EBS encryption by default.")
        if rtype in ("aws_lb_listener", "aws_alb_listener") and _attr(body, "protocol") == "HTTP" \
                and "redirect" not in body:
            add("TF-LB-HTTP", "MEDIUM", "Load balancer listener serves plain HTTP",
                "Redirect HTTP to HTTPS and use an ELBSecurityPolicy-TLS13 policy.")
        if rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy",
                     "aws_iam_group_policy"):
            m = re.search(r'(?s)policy\s*=\s*(?:jsonencode\((\{.*\})\)|<<-?(\w+)\n(.*?)\n\s*\2)', body)
            raw = (m.group(1) or m.group(3)) if m else ""
            if raw:
                for msg_sev in iam_issues_from_text(raw):
                    add("TF-IAM-" + msg_sev[0], msg_sev[1], msg_sev[2], msg_sev[3])
        if rtype == "aws_iam_user_policy_attachment" and "AdministratorAccess" in body:
            add("TF-IAM-ADMIN-USER", "HIGH", "AdministratorAccess attached to an IAM user",
                "Use roles with SSO; long-lived admin user keys are a top breach cause.")
        if rtype == "aws_cloudtrail" and _attr(body, "is_multi_region_trail") != "true":
            add("TF-CLOUDTRAIL-REGION", "LOW", "CloudTrail is not multi-region",
                "Set is_multi_region_trail = true.")
        if rtype == "google_storage_bucket" and \
                _attr(body, "uniform_bucket_level_access") != "true":
            add("TF-GCS-UBLA", "MEDIUM", "Uniform bucket-level access disabled",
                "Enable it so legacy object ACLs can't make objects public.")
        if rtype in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding") and \
                re.search(r"allUsers|allAuthenticatedUsers", body):
            add("TF-GCS-PUBLIC", "CRITICAL", "Bucket IAM grants allUsers/allAuthenticatedUsers",
                "Remove public principals.")
        if rtype == "google_compute_firewall" and "0.0.0.0/0" in body and \
                re.search(r'ports\s*=\s*\[[^\]]*"(22|3389)"', body):
            add("TF-GCP-FW-ADMIN", "HIGH", "SSH/RDP open to the internet",
                "Use IAP TCP forwarding and restrict source_ranges.")
        if rtype == "azurerm_storage_account":
            if _attr(body, "allow_nested_items_to_be_public") == "true":
                add("TF-AZ-BLOB-PUBLIC", "HIGH", "Blob public access allowed",
                    "Set allow_nested_items_to_be_public = false.")
            tls = _attr(body, "min_tls_version")
            if tls and tls != "TLS1_2":
                add("TF-AZ-TLS", "MEDIUM", f"min_tls_version = {tls}", "Use TLS1_2.")
        if rtype == "azurerm_network_security_rule" and \
                re.search(r'source_address_prefix\s*=\s*"(\*|0\.0\.0\.0/0|Internet)"', body) and \
                _attr(body, "access") == "Allow" and _attr(body, "direction") == "Inbound" and \
                re.search(r'destination_port_ranges?\s*=\s*\[?[^\n]*"(22|3389|\*)"', body):
            add("TF-AZ-NSG-ADMIN", "HIGH", "NSG allows SSH/RDP from the internet",
                "Use Azure Bastion / JIT access.")


# ---------------------------------------------------------------------------
# IAM policy documents
# ---------------------------------------------------------------------------

PRIVESC_ACTIONS = {
    "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy",
    "iam:attachrolepolicy", "iam:attachgrouppolicy", "iam:putuserpolicy", "iam:putrolepolicy",
    "iam:putgrouppolicy", "iam:createaccesskey", "iam:createloginprofile",
    "iam:updateloginprofile", "iam:updateassumerolepolicy", "iam:addusertogroup",
    "lambda:updatefunctioncode", "glue:updatedevendpoint", "ssm:sendcommand",
    "ec2:createlaunchtemplateversion", "cloudformation:createstack",
}


def iam_issues(policy: Any) -> List[Tuple[str, str, str, str]]:
    """Return (id, severity, message, fix) tuples for an IAM policy document."""
    out = []
    stmts = policy.get("Statement", []) if isinstance(policy, dict) else []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        acts = st.get("Action", [])
        acts = [acts] if isinstance(acts, str) else acts
        res = st.get("Resource", [])
        res = [res] if isinstance(res, str) else res
        la = {a.lower() for a in acts}
        sid = st.get("Sid", "")
        star_res = "*" in res
        if "*" in la and star_res:
            out.append(("ADMIN", "CRITICAL", f"Statement {sid} allows *:* (full admin)",
                        "Grant only the actions/resources needed."))
        elif any(a.endswith(":*") for a in la) and star_res:
            svc = sorted(a for a in la if a.endswith(":*"))
            out.append(("SERVICE-WILDCARD", "HIGH", f"Service-wide wildcard {svc} on Resource *",
                        "List specific actions and resource ARNs."))
        if "NotAction" in st:
            out.append(("NOTACTION", "HIGH", f"Allow with NotAction ({sid})",
                        "Allow+NotAction grants everything not listed, including future actions."))
        if "iam:passrole" in la and star_res:
            out.append(("PASSROLE", "HIGH", "iam:PassRole on Resource *",
                        "Scope PassRole to specific role ARNs (+ iam:PassedToService condition)."))
        esc = sorted(la & PRIVESC_ACTIONS)
        if esc and star_res:
            out.append(("PRIVESC", "HIGH", f"Privilege-escalation actions on *: {esc}",
                        "These let a principal grant itself more permissions; scope or remove."))
        princ = st.get("Principal")
        if (princ == "*" or (isinstance(princ, dict) and "*" in str(princ.get("AWS", "")))) \
                and not st.get("Condition"):
            out.append(("PUBLIC-PRINCIPAL", "CRITICAL", "Resource policy allows Principal * "
                        "without conditions", "Restrict principals or add aws:SourceAccount / "
                        "aws:PrincipalOrgID conditions."))
    return out


def iam_issues_from_text(raw: str) -> List[Tuple[str, str, str, str]]:
    """Best effort for jsonencode(HCL) or heredoc JSON inside Terraform."""
    try:
        return iam_issues(json.loads(raw))
    except ValueError:
        pass
    # HCL object syntax: convert the bits we need with regexes.
    out = []
    if re.search(r'Effect\s*=\s*"Allow"', raw):
        if re.search(r'Action\s*=\s*\[?\s*"\*"', raw) and re.search(r'Resource\s*=\s*\[?\s*"\*"', raw):
            out.append(("ADMIN", "CRITICAL", "Policy allows *:* (full admin)",
                        "Grant only the actions/resources needed."))
        elif re.search(r'"[a-z0-9]+:\*"', raw) and re.search(r'Resource\s*=\s*\[?\s*"\*"', raw):
            out.append(("SERVICE-WILDCARD", "HIGH", "Service-wide wildcard on Resource *",
                        "List specific actions and resource ARNs."))
    return out


def scan_iam_json(ctx: Ctx, doc: dict) -> None:
    for cid, sev, msg, fix in iam_issues(doc):
        ctx.add("IAM-" + cid, sev, ctx.line_of('"Statement"'), "policy", msg, fix)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


def scan_file(path: str, skip: set) -> List[Finding]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    ctx = Ctx(path, text, skip)
    base = os.path.basename(path).lower()
    if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile") \
            or base == "containerfile":
        scan_dockerfile(ctx)
    elif base.endswith(".tf"):
        scan_terraform(ctx)
    elif base.endswith(".json"):
        try:
            doc = json.loads(text)
        except ValueError:
            return []
        if isinstance(doc, dict) and "Statement" in doc:
            scan_iam_json(ctx, doc)
    elif base.endswith((".yaml", ".yml")):
        if yaml is None:
            return []
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError:
            return []
        parts = re.split(r"(?m)^---\s*$", text)
        offset = 0
        for i, doc in enumerate(docs):
            part = parts[i] if i < len(parts) else ""
            line = text.count("\n", 0, text.find(part, offset)) + 1 if part else 1
            offset = text.find(part, offset) + len(part) if part else offset
            if not isinstance(doc, dict):
                continue
            if "services" in doc and ("compose" in base or "version" in doc or
                                      any(isinstance(v, dict) and ("image" in v or "build" in v)
                                          for v in (doc.get("services") or {}).values())):
                scan_compose(ctx, doc)
            elif "apiVersion" in doc and "kind" in doc:
                if doc.get("kind") == "List":
                    for item in doc.get("items") or []:
                        if isinstance(item, dict):
                            scan_k8s_doc(ctx, item, line, part)
                else:
                    scan_k8s_doc(ctx, doc, line, part)
    return ctx.findings


SKIP_DIRS = {".git", "node_modules", ".terraform", "vendor", ".venv", "venv", "__pycache__"}


def iter_paths(root: str) -> Iterable[str]:
    if os.path.isfile(root):
        yield root
        return
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            yield os.path.join(dp, fn)


def to_sarif(findings: List[Finding]) -> dict:
    lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules = {f.check_id: {"id": f.check_id, "shortDescription": {"text": f.message[:120]},
                          "help": {"text": f.remediation}} for f in findings}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "iac-scanner", "rules": list(rules.values())}},
                      "results": [{"ruleId": f.check_id, "level": lvl[f.severity],
                                   "message": {"text": f"{f.resource}: {f.message}"},
                                   "locations": [{"physicalLocation": {
                                       "artifactLocation": {"uri": f.file.replace("\\", "/")},
                                       "region": {"startLine": max(1, f.line)}}}]}
                                  for f in findings]}]}


def main() -> int:
    ap = argparse.ArgumentParser(description="Scan Dockerfile/compose/Kubernetes/Terraform/IAM "
                                             "for security misconfigurations")
    ap.add_argument("--path", default=".")
    ap.add_argument("--skip", default="", help="Comma-separated check IDs to skip")
    ap.add_argument("--min-severity", default="LOW", choices=list(SEV_RANK))
    ap.add_argument("--fail-on", default="HIGH", choices=list(SEV_RANK))
    ap.add_argument("--output-json")
    ap.add_argument("--sarif")
    args = ap.parse_args()
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}

    findings: List[Finding] = []
    nfiles = 0
    for p in iter_paths(args.path):
        got = scan_file(p, skip)
        nfiles += 1
        findings += got
    findings = [f for f in findings if SEV_RANK[f.severity] >= SEV_RANK[args.min_severity]]
    findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.file, f.line))
    for f in findings:
        if os.path.isdir(args.path):
            f.file = os.path.relpath(f.file, args.path)

    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print("=== IaC Security Scanner ===")
    if yaml is None:
        print("  [i] PyYAML not installed: Kubernetes/compose YAML skipped (pip install pyyaml)")
    print(f"  Files examined: {nfiles}   Findings: {len(findings)} {counts}\n")
    for f in findings:
        print(f"  [{f.severity}] {f.check_id}  {f.file}:{f.line}  {f.resource}")
        print(f"      {f.message}")
        print(f"      fix: {f.remediation}")
    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump([asdict(f) for f in findings], fh, indent=2)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(findings), fh, indent=2)
    return 1 if any(SEV_RANK[f.severity] >= SEV_RANK[args.fail_on] for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
