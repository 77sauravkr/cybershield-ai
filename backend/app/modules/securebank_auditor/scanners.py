"""Scanner runners. Every external tool runs without a shell, with a clean environment, limits and a deadline."""

import asyncio
import contextlib
import json
import os
import re
import resource
import shutil
import signal
import socket
import ssl
import sys
import zipfile
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.core.config import get_settings
from app.core.exceptions import ApiError
from app.core.ssrf_guard import resolve_public
from app.modules.findings.service import Finding, patch_priority, severity_from_cvss

IMAGE = re.compile(r"^(?!.*\.\.)[a-z0-9][a-z0-9./:_-]{1,250}(@sha256:[a-f0-9]{64})?$")
TIMEOUT_S = 300
CODE_SUFFIXES = {".py", ".tf", ".yml", ".yaml", ".json", ".toml", ".cfg", ".ini", ".sh", ".env"}


class ScannerTimeout(Exception):
    pass


class ScannerMissing(Exception):
    pass


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (512 * 1024**2, 512 * 1024**2))


async def run_tool(args: list[str], cwd: str, timeout: int = TIMEOUT_S, ok: tuple[int, ...] = (0,)) -> bytes:
    if shutil.which(args[0]) is None:
        raise ScannerMissing(args[0])
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd, "TMPDIR": cwd, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}  # fmt: skip
    for name in ("HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE"):
        if name in os.environ:
            env[name] = os.environ[name]
    process = await asyncio.create_subprocess_exec(*args, cwd=cwd, env=env, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True, preexec_fn=_limits)  # fmt: skip
    try:
        out, err = await asyncio.wait_for(process.communicate(), timeout)
    except TimeoutError as exc:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        await process.wait()
        raise ScannerTimeout(args[0]) from exc
    if process.returncode not in ok:
        raise RuntimeError(f"{Path(args[0]).name} failed: {err.decode(errors='replace')[-300:]}")
    return out


def check_image(ref: str) -> str:
    if not IMAGE.fullmatch(ref):
        raise ApiError(422, "INVALID_IMAGE_REF", "Enter a valid image reference, such as registry.example.in/team/app:1.4.", [{"field": "target_ref", "issue": "format"}])  # fmt: skip
    return ref


def _trivy_base(mode: str) -> list[str]:
    s = get_settings()
    args = [s.trivy_path, mode, "--format", "json", "--quiet", "--timeout", "4m30s"]
    if s.trivy_cache_dir:
        args += ["--cache-dir", s.trivy_cache_dir]
    if s.trivy_offline:
        args += ["--skip-db-update", "--offline-scan"]
    return args


def trivy_findings(raw: bytes, internet: bool, kev: set[str]) -> list[Finding]:
    out = []
    for result in json.loads(raw or b"{}").get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            scores = [c.get("V3Score") for c in (v.get("CVSS") or {}).values() if c.get("V3Score")]
            score = max(scores) if scores else {"CRITICAL": 9.3, "HIGH": 7.8, "MEDIUM": 5.5, "LOW": 3.1}.get(v["Severity"], 4.0)  # fmt: skip
            cve, listed = v["VulnerabilityID"], v["VulnerabilityID"] in kev
            out.append(cve_finding(v["PkgName"], v.get("InstalledVersion", ""), v.get("FixedVersion"), cve, score, listed, internet, v.get("Title") or cve, "trivy"))  # fmt: skip
        for m in result.get("Misconfigurations") or []:
            severity = m["Severity"].lower() if m["Severity"].lower() in ("critical", "high", "medium", "low") else "low"  # fmt: skip
            out.append(Finding("iac_misconfig", f"{m['Title']} ({result['Target']})", severity, {"critical": 85, "high": 68, "medium": 45, "low": 20}[severity], m.get("Resolution") or m.get("Description", ""), f"{m['ID']}|{result['Target']}", "SBA_IAC", evidence={"scanner": "trivy_config", "check": m["ID"], "file": result["Target"], "line": (m.get("CauseMetadata") or {}).get("StartLine")}))  # fmt: skip
    return out


def cve_finding(name: str, installed: str, fixed: str | None, cve: str, score: float, kev: bool, internet: bool, summary: str, scanner: str) -> Finding:  # fmt: skip
    severity = "critical" if kev and score >= 7 else severity_from_cvss(score)
    fix = f"Upgrade {name} from {installed} to {fixed} or later, then rebuild and redeploy." if fixed else f"No fixed release of {name} is published yet. Limit its exposure and watch the advisory."  # fmt: skip
    return Finding(
        "cve", f"{cve}: {name} {installed}", severity, patch_priority(score, kev, internet), fix, f"{cve}|{name}", "SBA_KEV_CVE" if kev else "SBA_CVE", cve_id=cve[:32], package=name[:200],
        installed=installed, fixed=fixed, cvss=score, kev=kev, evidence={"scanner": scanner, "summary": summary[:500]},
    )  # fmt: skip


async def trivy_image(ref: str, cwd: str) -> bytes:
    return await run_tool([*_trivy_base("image"), "--scanners", "vuln,misconfig", check_image(ref)], cwd)


async def trivy_config(cwd: str, folder: str) -> bytes:
    return await run_tool([*_trivy_base("config"), folder], cwd)


# --- code and infrastructure files ----------------------------------------------------------------------------------
def unpack(filename: str, data: bytes, folder: Path) -> list[str]:
    """Extract source text only, with zip-slip, link and size checks. Nothing in the archive is ever run."""
    names: list[str] = []
    if not filename.lower().endswith(".zip"):
        name = re.sub(r"[^\w.-]", "_", Path(filename).name)[:120] or "file.txt"
        (folder / name).write_bytes(data)
        return [name]
    import io

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ApiError(422, "MALFORMED_ARTIFACT", "The archive could not be opened.") from exc
    total = 0
    if len(archive.infolist()) > 10_000:
        raise ApiError(422, "MALFORMED_ARTIFACT", "The archive holds more than 10,000 entries.")
    for item in archive.infolist():
        path = Path(item.filename)
        is_link = (item.external_attr >> 16) & 0o170000 == 0o120000
        if item.is_dir() or is_link:
            continue
        if path.is_absolute() or ".." in path.parts:
            raise ApiError(422, "MALFORMED_ARTIFACT", "The archive contains an unsafe path.")
        if path.suffix.lower() not in CODE_SUFFIXES and not path.name.lower().startswith("dockerfile"):
            continue
        total += item.file_size
        if total > 100 * 1024**2:
            raise ApiError(422, "MALFORMED_ARTIFACT", "The archive is larger than 100 MB once opened.")
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive.read(item))
        names.append(str(path))
    if not names:
        raise ApiError(422, "MALFORMED_ARTIFACT", "The archive holds no Python, Terraform, YAML, JSON or Docker files.")
    return names


BANDIT_FIX = {
    "B105": "Move the secret to a secrets manager and rotate it.", "B106": "Move the secret to a secrets manager and rotate it.", "B107": "Do not give secrets default values.",
    "B303": "Use SHA-256 or stronger; use Argon2id for passwords.", "B324": "Use SHA-256 or stronger; use Argon2id for passwords.", "B501": "Remove verify=False and trust the right certificate authority.",
    "B602": "Pass arguments as a list and drop shell=True.", "B608": "Use bound parameters instead of building SQL text.", "B301": "Do not unpickle untrusted data; use JSON.", "B506": "Use yaml.safe_load.",
}  # fmt: skip


async def bandit(cwd: str, folder: str) -> list[Finding]:
    raw = await run_tool([sys.executable, "-m", "bandit", "-r", folder, "-f", "json", "-q", "--exit-zero"], cwd)
    out = []
    for r in json.loads(raw or b"{}").get("results", []):
        severity = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}[r["issue_severity"]]
        file = os.path.relpath(r["filename"], folder)
        out.append(Finding("code_misconfig", f"{r['issue_text'].split('.')[0]} ({file}:{r['line_number']})", severity, {"high": 70, "medium": 45, "low": 18}[severity], BANDIT_FIX.get(r["test_id"], f"See {r['more_info']}"), f"{r['test_id']}|{file}|{r['line_number']}", "SBA_CODE", evidence={"scanner": "bandit", "check": r["test_id"], "file": file, "line": r["line_number"], "confidence": r["issue_confidence"].lower()}))  # fmt: skip
    return out


EOL = {  # official end-of-life dates
    ("python", "2.7"): "2020-01-01", ("python", "3.6"): "2021-12-23", ("python", "3.7"): "2023-06-27", ("python", "3.8"): "2024-10-07", ("python", "3.9"): "2025-10-31",
    ("node", "12"): "2022-04-30", ("node", "14"): "2023-04-30", ("node", "16"): "2023-09-11", ("node", "18"): "2025-04-30", ("node", "20"): "2026-04-30",
    ("ubuntu", "18.04"): "2023-05-31", ("ubuntu", "20.04"): "2025-05-31", ("debian", "9"): "2022-06-30", ("debian", "10"): "2024-06-30", ("centos", "7"): "2024-06-30", ("centos", "8"): "2021-12-31",
    ("alpine", "3.16"): "2024-05-23", ("alpine", "3.17"): "2024-11-22", ("alpine", "3.18"): "2025-05-09", ("alpine", "3.19"): "2025-11-01", ("postgres", "12"): "2024-11-21", ("postgres", "13"): "2025-11-13",
}  # fmt: skip


def eol_finding(image: str, where: str) -> Finding | None:
    match = re.match(r"(?:.*/)?([a-z]+):(\d+(?:\.\d+)?)", image)
    if not match:
        return None
    name, version = match.groups()
    ended = EOL.get((name, version)) or EOL.get((name, version.split(".")[0]))
    if not ended or date.fromisoformat(ended) > datetime.now(UTC).date():
        return None
    return Finding("eol_runtime", f"{name} {version} stopped getting security fixes on {ended}", "high", 70, f"Move to a supported {name} release and rebuild the image.", f"eol|{name}|{version}|{where}", "SBA_EOL", evidence={"scanner": "eol", "file": where, "image": image, "ended": ended})  # fmt: skip


def _iac(check: str, title: str, severity: str, fix: str, file: str, line: int | None = None) -> Finding:
    return Finding("iac_misconfig", f"{title} ({file})", severity, {"critical": 85, "high": 68, "medium": 45, "low": 20}[severity], fix, f"{check}|{file}|{line or ''}", "SBA_IAC", evidence={"scanner": "builtin_config", "check": check, "file": file, "line": line})  # fmt: skip


def builtin_config(folder: Path, names: list[str]) -> list[Finding]:
    """A small set of high-value checks that always run, so audits still work where Trivy is not installed."""
    out: list[Finding] = []
    for name in names:
        text = (folder / name).read_text(errors="replace")
        lines = text.splitlines()
        lower = Path(name).name.lower()
        if lower.startswith("dockerfile") or lower.endswith(".dockerfile"):
            users = [line.split()[1] for line in lines if re.match(r"(?i)^user\s+\S", line)]
            if not users or users[-1].split(":")[0] in ("root", "0"):
                out.append(_iac("DF-ROOT", "Container runs as root", "high", "Add a USER instruction with an unprivileged account.", name))  # fmt: skip
            for number, line in enumerate(lines, 1):
                if match := re.match(r"(?i)^from\s+(?:--\S+\s+)?(\S+)", line):
                    image = match[1].lower()
                    if ":" not in image.rsplit("/", 1)[-1] and image != "scratch" and "@" not in image and not re.search(rf"(?im)^from .* as {re.escape(image)}\s*$", text) or image.endswith(":latest"):  # fmt: skip
                        out.append(_iac("DF-LATEST", "Base image version is not pinned", "medium", "Pin the base image to a version and digest.", name, number))  # fmt: skip
                    if eol := eol_finding(image, name):
                        out.append(eol)
                if re.match(r"(?i)^(env|arg)\s+\S*(password|secret|token|api_key)\S*[= ]\s*\S+", line):
                    out.append(_iac("DF-SECRET", "Secret stored in an image layer", "critical", "Pass secrets at run time and rotate this one.", name, number))  # fmt: skip
        elif lower.endswith(".tf"):
            checks = [
                ("TF-OPEN-SG", r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"', "high", "Network rule open to the whole internet", "Limit the rule to known address ranges."),
                ("TF-PUBLIC-S3", r'acl\s*=\s*"public-read', "critical", "Storage bucket is public", "Remove the public ACL and block public access."),
                ("TF-RDS-PUBLIC", r"publicly_accessible\s*=\s*true", "critical", "Database is reachable from the internet", "Set publicly_accessible to false."),
                ("TF-NO-ENCRYPT", r"(storage_encrypted|encrypted)\s*=\s*false", "high", "Storage encryption is switched off", "Turn encryption on with a KMS key."),
                ("TF-SECRET", r'(password|secret_key|access_key)\s*=\s*"[^"$\s]{6,}"', "critical", "Secret written in Terraform code", "Read it from a secrets manager and rotate it."),
            ]  # fmt: skip
            for check, pattern, severity, title, fix in checks:
                for match in re.finditer(pattern, text):
                    before = text[: match.start()]
                    if check == "TF-OPEN-SG" and "egress" in before[before.rfind("{", 0, max(before.rfind("\n"), 0)) - 40 :]:  # fmt: skip
                        continue
                    out.append(_iac(check, title, severity, fix, name, before.count("\n") + 1))
        elif lower.endswith((".yml", ".yaml")):
            try:
                documents = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
            except yaml.YAMLError:
                continue
            for doc in documents:
                spec = doc.get("spec") or {}
                pod = (spec.get("template") or {}).get("spec") if isinstance(spec, dict) else None
                pod = pod or (spec if doc.get("kind") == "Pod" else None) or {}
                containers = [c for c in pod.get("containers") or [] if isinstance(c, dict)]
                if pod.get("hostNetwork") or pod.get("hostPID"):
                    out.append(_iac("K8S-HOST", "Pod shares the host network or process space", "high", "Remove hostNetwork and hostPID.", name))  # fmt: skip
                for c in containers:
                    security = c.get("securityContext") or {}
                    if security.get("privileged"):
                        out.append(_iac("K8S-PRIV", f"Container {c.get('name')} is privileged", "critical", "Remove privileged: true.", name))  # fmt: skip
                    if not (security.get("runAsNonRoot") or (pod.get("securityContext") or {}).get("runAsNonRoot")):
                        out.append(_iac("K8S-ROOT", f"Container {c.get('name')} may run as root", "medium", "Set runAsNonRoot: true.", name))  # fmt: skip
                    if not (c.get("resources") or {}).get("limits"):
                        out.append(_iac("K8S-LIMITS", f"Container {c.get('name')} has no resource limits", "low", "Set CPU and memory limits.", name))  # fmt: skip
                    if eol := eol_finding(str(c.get("image", "")), name):
                        out.append(eol)
                for service, c in (doc.get("services") or {}).items() if isinstance(doc.get("services"), dict) else ():
                    if isinstance(c, dict) and c.get("privileged"):
                        out.append(_iac("DC-PRIV", f"Service {service} is privileged", "critical", "Remove privileged: true.", name))  # fmt: skip
                    if isinstance(c, dict) and any("docker.sock" in str(v) for v in c.get("volumes") or []):
                        out.append(_iac("DC-SOCK", f"Service {service} can control Docker", "critical", "Do not mount docker.sock.", name))  # fmt: skip
    return out


# --- TLS ------------------------------------------------------------------------------------------------------------
WEAK = re.compile(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5|anon", re.I)


def _handshake(address: str, port: int, host: str, version: ssl.TLSVersion | None, verify: bool, ciphers: str | None = None) -> dict[str, Any] | None:  # fmt: skip
    context = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        if version:
            context.minimum_version = context.maximum_version = version
        context.set_ciphers(ciphers or ("ALL:@SECLEVEL=0" if not verify else "DEFAULT"))
        with socket.create_connection((address, port), 5) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
            return {"version": tls.version(), "cipher": (tls.cipher() or ("",))[0], "der": tls.getpeercert(True)}
    except ssl.SSLCertVerificationError as exc:
        return {"error": exc.verify_message}
    except (ssl.SSLError, OSError, ValueError):
        return None


def _tls_probe(address: str, port: int, host: str) -> dict[str, Any]:
    V = ssl.TLSVersion
    versions = {}
    for name, version in (("TLSv1.0", V.TLSv1), ("TLSv1.1", V.TLSv1_1), ("TLSv1.2", V.TLSv1_2), ("TLSv1.3", V.TLSv1_3)):  # fmt: skip
        versions[name] = _handshake(address, port, host, version, False)
    best = _handshake(address, port, host, None, False)
    trusted = _handshake(address, port, host, None, True)
    weak = _handshake(address, port, host, V.TLSv1_2, False, "RC4:3DES:NULL:EXPORT:MD5:@SECLEVEL=0")
    return {"versions": {k: bool(v) for k, v in versions.items()}, "best": best, "trusted": trusted, "weak": weak}


async def tls_check(host: str, port: int = 443) -> tuple[dict[str, Any], list[Finding]]:
    address = await resolve_public(host, port)
    probe = await asyncio.wait_for(asyncio.to_thread(_tls_probe, address, port, host), 60)
    if probe["best"] is None:
        raise RuntimeError("The server did not complete a TLS handshake.")
    cert = x509.load_der_x509_certificate(probe["best"]["der"])
    days = (cert.not_valid_after_utc - datetime.now(UTC)).days
    out: list[Finding] = []

    def add(check: str, title: str, severity: str, cvss: float, fix: str) -> None:
        out.append(Finding("tls", f"{title} on {host}", severity, patch_priority(cvss, False, True) if severity != "low" else 25, fix, f"{check}|{host}:{port}", f"SBA_{check}", cvss=cvss, evidence={"scanner": "tls", "check": check, "host": host}))  # fmt: skip

    for old in ("TLSv1.0", "TLSv1.1"):
        if probe["versions"][old]:
            add(f"TLS_{old[-3:].replace('.', '')}", f"{old} is still accepted", "high", 7.4, "Accept only TLS 1.2 and TLS 1.3.")  # fmt: skip
    if not probe["versions"]["TLSv1.3"]:
        add("TLS_NO13", "TLS 1.3 is not offered", "low", 3.1, "Turn on TLS 1.3.")
    if probe["weak"] or WEAK.search(probe["best"]["cipher"]):
        add("TLS_WEAK", "Weak ciphers are accepted", "high", 7.4, "Allow only AEAD ciphers such as AES-GCM and ChaCha20.")
    if days < 0:
        add("TLS_EXPIRED", "The certificate has expired", "critical", 9.1, "Renew the certificate now and automate renewal.")  # fmt: skip
    elif days < 14:
        add("TLS_EXPIRING", f"The certificate expires in {days} days", "high", 7.0, "Renew the certificate and automate renewal.")  # fmt: skip
    problem = (probe["trusted"] or {}).get("error")
    if problem and days >= 0:
        add("TLS_CHAIN", f"The certificate is not trusted ({problem})", "high", 7.4, "Serve the full chain and a certificate that matches the host name.")  # fmt: skip
    key = cert.public_key()
    size = key.key_size if isinstance(key, rsa.RSAPublicKey | ec.EllipticCurvePublicKey) else 256
    if isinstance(key, rsa.RSAPublicKey) and size < 2048:
        add("TLS_KEY", f"The RSA key has only {size} bits", "high", 7.5, "Use RSA 2048 bits or more, or ECDSA P-256.")
    worst = max((f.cvss or 0 for f in out), default=0)
    grade = "F" if days < 0 or problem else "C" if worst >= 7 else "B" if out else "A"
    summary = {
        "host": host, "grade": grade, "protocols": probe["versions"], "cipher": probe["best"]["cipher"], "negotiated": probe["best"]["version"], "issuer": cert.issuer.rfc4514_string()[:200],
        "expires_at": cert.not_valid_after_utc.isoformat(), "days_left": days, "chain_trusted": not problem, "key_bits": size,
    }  # fmt: skip
    return summary, out
