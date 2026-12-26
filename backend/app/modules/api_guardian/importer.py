"""Turn an OpenAPI 3.x, Swagger 2 or Postman document into an endpoint list. Remote references are refused."""

import json
import re
from typing import Any

import yaml

from app.core.exceptions import ApiError

METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
MAX_ENDPOINTS = 2000


def bad(message: str, code: str = "INVALID_SPEC") -> ApiError:
    return ApiError(422, code, message, [{"field": "file", "issue": message}])


class _Loader(yaml.SafeLoader):
    """Safe loader that also refuses anchors, which are how a small file grows into gigabytes."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise bad("YAML aliases are not allowed in an API specification.")
        return super().compose_node(parent, index)


def load(data: bytes) -> dict[str, Any]:
    if len(data) > 5 * 1024 * 1024:
        raise ApiError(413, "PAYLOAD_TOO_LARGE", "The specification is larger than 5 MB.")
    try:
        text = data.decode("utf-8-sig")
        doc = json.loads(text) if text.lstrip().startswith("{") else yaml.load(text, Loader=_Loader)  # noqa: S506  # nosec B506 - subclass of SafeLoader
    except json.JSONDecodeError as exc:
        raise bad(f"Invalid JSON at line {exc.lineno}: {exc.msg}.") from exc
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise bad(f"Invalid YAML{f' at line {mark.line + 1}' if mark else ''}.") from exc
    except (UnicodeDecodeError, RecursionError) as exc:
        raise bad("The file could not be read.") from exc
    if not isinstance(doc, dict):
        raise bad("The file must hold one object.")
    refuse_remote_refs(doc)
    return doc


def refuse_remote_refs(doc: Any) -> None:
    stack = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            target = node.get("$ref")
            if isinstance(target, str) and not target.startswith("#"):
                raise bad("Remote $ref links are not allowed. Bundle the file first.", "REMOTE_REF_BLOCKED")
            stack += node.values()
        elif isinstance(node, list):
            stack += node


def _scheme(doc: dict[str, Any], names: list[dict[str, Any]] | None) -> str:
    if names is None:
        names = doc.get("security")
    if not names or any(not n for n in names):
        return "none"
    known = (doc.get("components") or {}).get("securitySchemes") or doc.get("securityDefinitions") or {}
    item = known.get(next(iter(names[0])), {})
    kind = item.get("type", "unknown")
    if kind == "http":
        return "bearer_jwt" if item.get("scheme", "").lower() == "bearer" else f"http_{item.get('scheme', 'basic')}"[:48]
    return {"apiKey": "api_key", "oauth2": "oauth2", "openIdConnect": "openid_connect", "basic": "http_basic", "mutualTLS": "mtls"}.get(kind, "unknown")  # fmt: skip


def openapi(doc: dict[str, Any]) -> tuple[str | None, list[dict[str, Any]]]:
    version = str(doc.get("openapi") or doc.get("swagger") or "")
    if not version.startswith(("3.", "2.")):
        raise bad("Only OpenAPI 3.x, Swagger 2.0 and Postman 2.x files are supported.")
    if doc.get("openapi"):
        servers = doc.get("servers") or []
        base = servers[0].get("url") if servers and isinstance(servers[0], dict) else None
    else:
        base = f"https://{doc['host']}{doc.get('basePath', '')}" if doc.get("host") else None
    out = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict) or not str(path).startswith("/"):
            continue
        for method in METHODS:
            if isinstance(op := item.get(method), dict):
                out.append({"method": method.upper(), "path_pattern": str(path)[:512], "auth_scheme": _scheme(doc, op.get("security")), "operation_id": (op.get("operationId") or "")[:128] or None})  # fmt: skip
    return base, out


def postman(doc: dict[str, Any]) -> tuple[str | None, list[dict[str, Any]]]:
    out, base, stack = [], None, list(doc.get("item") or [])
    while stack:
        item = stack.pop()
        stack += item.get("item") or []
        request = item.get("request")
        if not isinstance(request, dict):
            continue
        url = request.get("url")
        raw = url.get("raw", "") if isinstance(url, dict) else str(url or "")
        raw = raw.split("?")[0].split("#")[0]
        match = re.match(r"^(https?://[^/]+|\{\{[^}]+\}\})?(/.*)?$", raw)
        if not match:
            continue
        if match[1] and match[1].startswith("http") and base is None:
            base = match[1]
        path = re.sub(r":(\w+)", r"{\1}", re.sub(r"\{\{(\w+)\}\}", r"{\1}", match[2] or "/"))
        auth = (request.get("auth") or doc.get("auth") or {}).get("type")
        out.append({"method": str(request.get("method", "GET")).upper()[:10], "path_pattern": path[:512], "auth_scheme": {"bearer": "bearer_jwt", "apikey": "api_key", "basic": "http_basic", "oauth2": "oauth2"}.get(auth, "none" if auth in (None, "noauth") else "unknown"), "operation_id": str(item.get("name", ""))[:128] or None})  # fmt: skip
    return base, out


def parse_spec(data: bytes) -> tuple[str | None, list[dict[str, Any]]]:
    doc = load(data)
    is_postman = "postman" in str((doc.get("info") or {}).get("schema", "")).lower() if isinstance(doc.get("info"), dict) else False  # fmt: skip
    base, endpoints = postman(doc) if is_postman else openapi(doc)
    unique = {(e["method"], e["path_pattern"]): e for e in endpoints}
    if not unique:
        raise bad("No endpoints were found in this file.")
    if len(unique) > MAX_ENDPOINTS:
        raise bad(f"The file lists more than {MAX_ENDPOINTS} endpoints.")
    return base, list(unique.values())
