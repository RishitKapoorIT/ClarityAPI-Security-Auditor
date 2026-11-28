"""OpenAPI 3.0 / Swagger JSON & YAML parser."""

import json
import re
from typing import Any
import yaml

from app.models import EndpointSpec, OpenApiParseResponse

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}


def parse_openapi_spec(spec_content: str) -> OpenApiParseResponse:
    """Parse an OpenAPI/Swagger JSON or YAML string into structured endpoints."""
    raw = spec_content.strip()
    if not raw:
        raise ValueError("OpenAPI specification content is empty.")

    data: Any
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid JSON/YAML OpenAPI specification: {exc}") from exc

    if not isinstance(data, dict) or "paths" not in data:
        raise ValueError("Specification must be an object containing a 'paths' field.")

    info = data.get("info") or {}
    title = str(info.get("title") or "Untitled API")
    version = str(info.get("version") or "1.0.0")

    server_url = ""
    servers = data.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        if isinstance(first, dict) and first.get("url"):
            server_url = str(first["url"]).rstrip("/")
    elif data.get("host"):
        scheme = (data.get("schemes") or ["https"])[0]
        base_path = str(data.get("basePath") or "").rstrip("/")
        server_url = f"{scheme}://{data['host']}{base_path}"

    global_security = bool(data.get("security"))
    endpoints: list[EndpointSpec] = []

    paths = data.get("paths") or {}
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        path_params = re.findall(r"\{([^}]+)\}", str(path))

        for method, operation in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue

            op_params = list(path_params)
            for param in operation.get("parameters") or []:
                if isinstance(param, dict) and param.get("name"):
                    name = str(param["name"])
                    if name not in op_params:
                        op_params.append(name)

            op_security = operation.get("security")
            requires_auth = bool(op_security) if op_security is not None else global_security

            endpoints.append(
                EndpointSpec(
                    method=method.upper(),
                    path=str(path),
                    summary=str(operation.get("summary") or operation.get("operationId") or ""),
                    requires_auth=requires_auth,
                    parameters=op_params,
                )
            )

    return OpenApiParseResponse(
        title=title,
        version=version,
        server_url=server_url,
        endpoints=endpoints,
    )
