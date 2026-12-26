"""Read package lists from SBOMs and lockfiles. Nothing is installed or executed."""

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from app.core.exceptions import ApiError

ECOSYSTEMS = {
    "pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "gem": "RubyGems", "cargo": "crates.io", "nuget": "NuGet",
    "composer": "Packagist", "deb": "Debian", "apk": "Alpine",
}  # fmt: skip
MAX_PACKAGES = 5000


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str


def malformed(message: str, line: int | None = None) -> ApiError:
    return ApiError(422, "MALFORMED_ARTIFACT", message, [{"field": "file", "issue": message, "line": line}])


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise malformed(f"The file is not valid JSON: {exc.msg} at line {exc.lineno}, column {exc.colno}.", exc.lineno) from exc  # fmt: skip
    except RecursionError as exc:
        raise malformed("The file is nested too deeply.") from exc


def parse_purl(purl: str) -> Package | None:
    match = re.fullmatch(r"pkg:([a-z0-9.+-]+)/([^@?#]+)@([^?#]+)(?:\?([^#]*))?(?:#.*)?", purl)
    if not match:
        return None
    kind, path, version, _ = match.groups()
    ecosystem = ECOSYSTEMS.get(kind)
    if not ecosystem:
        return None
    parts = [unquote(p) for p in path.split("/")]
    name = parts[-1] if kind in ("deb", "apk") else ":".join(["." .join(parts[:-1]), parts[-1]]) if kind == "maven" else "/".join(parts)  # fmt: skip
    return Package(ecosystem, name.lower() if kind == "pypi" else name, unquote(version))


def cyclonedx(doc: dict[str, Any]) -> list[Package]:
    out, stack = [], list(doc.get("components") or [])
    while stack:
        item = stack.pop()
        if not isinstance(item, dict):
            raise malformed("A CycloneDX component is not an object.")
        if package := parse_purl(str(item.get("purl", ""))):
            out.append(package)
        stack += item.get("components") or []
    return out


def spdx(doc: dict[str, Any]) -> list[Package]:
    out = []
    for item in doc.get("packages") or []:
        for ref in item.get("externalRefs") or []:
            if ref.get("referenceType") == "purl" and (package := parse_purl(str(ref.get("referenceLocator", "")))):
                out.append(package)
    return out


def requirements(text: str) -> list[Package]:
    out = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.split(r"\s+#|^#", raw)[0].split(";")[0].strip().rstrip("\\").strip()
        if not line or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$", line)
        if not match:
            raise malformed(f"Line {number} is not a requirement we can read.", number)
        pinned = re.match(r"===?\s*([^\s,*]+)$", match[2].split("--hash")[0].strip())
        if pinned:
            out.append(Package("PyPI", re.sub(r"[-_.]+", "-", match[1]).lower(), pinned[1]))
    return out


def package_lock(doc: dict[str, Any]) -> list[Package]:
    out = []
    if isinstance(doc.get("packages"), dict):
        for path, item in doc["packages"].items():
            if path and isinstance(item, dict) and item.get("version") and not item.get("link"):
                out.append(Package("npm", item.get("name") or path.rsplit("node_modules/", 1)[-1], item["version"]))
        return out
    stack = list((doc.get("dependencies") or {}).items())
    while stack:
        name, item = stack.pop()
        out.append(Package("npm", name, str(item.get("version", ""))))
        stack += list((item.get("dependencies") or {}).items())
    return out


def poetry_lock(text: str) -> list[Package]:
    import tomllib

    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise malformed(f"The lock file is not valid TOML: {exc}.") from exc
    return [Package("PyPI", p["name"].lower(), p["version"]) for p in doc.get("package", []) if "version" in p]


def parse(filename: str, data: bytes) -> tuple[str, list[Package]]:
    """Return (format, packages) or raise a 422 with the line that is wrong."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise malformed("The file is not UTF-8 text.") from exc
    name = filename.lower().rsplit("/", 1)[-1]
    if name.endswith(".txt"):
        kind, packages = "requirements", requirements(text)
    elif name in ("poetry.lock", "uv.lock"):
        kind, packages = "python_lock", poetry_lock(text)
    elif name.endswith(".json"):
        doc = _json(text)
        if not isinstance(doc, dict):
            raise malformed("The file must hold one JSON object.")
        if doc.get("bomFormat") == "CycloneDX":
            kind, packages = "cyclonedx", cyclonedx(doc)
        elif "spdxVersion" in doc:
            kind, packages = "spdx", spdx(doc)
        elif "lockfileVersion" in doc:
            kind, packages = "package_lock", package_lock(doc)
        else:
            raise malformed("This JSON is not a CycloneDX SBOM, an SPDX SBOM or a package-lock file.")
    else:
        raise ApiError(422, "UNSUPPORTED_FILE", "Upload a CycloneDX or SPDX SBOM, requirements.txt, package-lock.json, poetry.lock or uv.lock.")  # fmt: skip
    unique = sorted({p for p in packages if p.version}, key=lambda p: (p.ecosystem, p.name))
    if not unique:
        raise malformed("No packages with exact versions were found in this file.")
    if len(unique) > MAX_PACKAGES:
        raise malformed(f"The file lists more than {MAX_PACKAGES} packages.")
    return kind, unique
