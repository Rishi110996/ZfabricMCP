"""ZFabric GraphQL client — JWT auth + named query execution."""
from __future__ import annotations
import json, logging, time, uuid
from pathlib import Path
from typing import Any
import httpx, jwt
from config import settings

logger = logging.getLogger(__name__)
_cache: dict[str, Any] = {"token": None, "expires_at": 0}


def _build_assertion() -> str:
    key_path = Path(settings.zfabric_private_key_path)
    if not key_path.exists():
        raise FileNotFoundError(f"Private key not found: {key_path}")
    now = int(time.time())
    return jwt.encode(
        {"iss": settings.zfabric_client_id, "sub": settings.zfabric_client_id,
         "aud": settings.zfabric_audience_jwt, "iat": now, "exp": now + 180,
         "jti": str(uuid.uuid4())},
        key_path.read_bytes(), algorithm="RS256",
        headers={"alg": "RS256", "typ": "JWT", "kid": settings.zfabric_kid})


async def _get_token() -> str:
    now = time.time()
    if _cache["token"] and _cache["expires_at"] > now + 60:
        return _cache["token"]
    async with httpx.AsyncClient(verify=settings.zfabric_verify_tls) as c:
        r = await c.post(settings.zfabric_token_url, data={
            "grant_type": "client_credentials",
            "client_id": settings.zfabric_client_id,
            "client_assertion": _build_assertion(),
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "audience": settings.zfabric_audience_token,
            "scope": settings.zfabric_scopes,
            "expires_in": "1800",
        }, headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=30)
        r.raise_for_status()
        token = r.json().get("access_token")
        if not token:
            raise RuntimeError(f"No access_token: {r.json()}")
    _cache["token"] = token
    _cache["expires_at"] = now + 1700
    logger.info("[ZFabric] Fresh token acquired")
    return token


async def execute_query(query_name: str, params: dict[str, Any],
                         *, origin: str | None = None) -> list[dict]:
    """Execute a ZFabric named query. Returns flattened rows."""
    origin = origin or settings.zfabric_origin
    token = await _get_token()
    payload = {
        "query": "query querySql($req: Json!) { queryExecPassthrough(value: $req) { rows } }",
        "variables": {"req": {
            "query": query_name, "origin": origin,
            "queryId": str(uuid.uuid4()),
            "params": {k: str(v) for k, v in params.items()},
        }},
    }
    headers = {
        "Content-Type": "application/json", "Accept": "*/*",
        "authorization": f"Bearer {token}",
        "graphqlname": settings.zfabric_graphql_name,
    }
    if settings.zfabric_authority:
        headers["authority"] = settings.zfabric_authority

    logger.info("[ZFabric] %s params=%s", query_name, list(params.keys()))
    async with httpx.AsyncClient(verify=settings.zfabric_verify_tls) as c:
        r = await c.post(settings.zfabric_graphql_url, json=payload,
                         headers=headers, timeout=settings.zfabric_timeout)
        r.raise_for_status()
        result = r.json()
    if "errors" in result:
        raise RuntimeError(f"GraphQL errors: {json.dumps(result['errors'])}")

    rows = result.get("data", {}).get("queryExecPassthrough", {}).get("rows", [])
    if isinstance(rows, str):
        try: rows = json.loads(rows)
        except json.JSONDecodeError: rows = [{"raw": rows}]
    if not isinstance(rows, list):
        rows = [rows] if rows else []

    flat = []
    for row in rows:
        if isinstance(row, str):
            try: row = json.loads(row)
            except json.JSONDecodeError: row = {"raw": row}
        if isinstance(row, dict):
            f = {}
            for k, v in row.items():
                if isinstance(v, dict):
                    for sk, sv in v.items(): f[f"{k}.{sk}"] = sv
                else: f[k] = v
            flat.append(f)
        else:
            flat.append({"raw": str(row)})

    logger.info("[ZFabric] %s → %d rows", query_name, len(flat))
    return flat
