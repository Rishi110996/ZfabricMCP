"""ZFabric MCP Server — Zscaler production log queries.

Usage:
    python server.py                # Streamable HTTP (for OpenWebUI)
    python server.py --sse          # SSE transport
    python server.py --stdio        # stdio (for testing)

OpenWebUI URL: http://localhost:8766/mcp
"""
from __future__ import annotations
import sys, logging
from datetime import datetime, timezone, timedelta
_V2 = False
try:
    from mcp.server.fastmcp import FastMCP as _MCP, Context
except ImportError:
    from mcp.server.mcpserver import MCPServer as _MCP
    _V2 = True
    try:
        from mcp.server.mcpserver import Context
    except ImportError:
        Context = None

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")
logger = logging.getLogger("zfabric.mcp")
from config import settings

if _V2:
    mcp = _MCP(name="ZFabric", description="ZFabric MCP — Zscaler production log queries.")
else:
    mcp = _MCP(name="ZFabric", instructions="ZFabric MCP — Zscaler production log queries.",
               host=settings.mcp_host, port=settings.mcp_port, stateless_http=True)

def _ago(d): return int((datetime.now(timezone.utc) - timedelta(days=d)).timestamp())
def _now(): return int(datetime.now(timezone.utc).timestamp())
async def _emit(ctx, m):
    if ctx:
        try: ctx.info(m)
        except: pass
    logger.info(m)
async def _warn(ctx, m):
    if ctx:
        try: ctx.warning(m)
        except: pass
    logger.warning(m)

# ── SPM_YARA_HITS tools ──────────────────────────────────────

@mcp.tool(name="zfabric_signature_hits",
    description="Get hit counts for YARA/SPM signatures. malsig_ids: comma-separated. days: lookback.")
async def zfabric_signature_hits(malsig_ids: str, days: int = 7,
                                  limit: int = 40000, ctx: Context = None) -> dict:
    from client import execute_query
    ids = f"({malsig_ids.strip()})" if not malsig_ids.strip().startswith("(") else malsig_ids.strip()
    await _emit(ctx, f"📊 Signature hits: {ids} (last {days}d)")
    try:
        rows = await execute_query("SPM_YARA_HITS", {"stime": str(_ago(days)),
            "etime": str(_now()), "malsig_id": ids, "offset": "0", "limit": str(limit)})
        await _emit(ctx, f"✅ {len(rows)} records")
        return {"ok": True, "count": len(rows), "rows": rows[:200], "truncated": len(rows)>200}
    except Exception as e:
        await _warn(ctx, f"❌ {e}"); return {"ok": False, "error": str(e)}

@mcp.tool(name="zfabric_signature_urls",
    description="All destination URLs hit by signature(s). Reveals C2 infrastructure.")
async def zfabric_signature_urls(malsig_ids: str, days: int = 7, ctx: Context = None) -> dict:
    from client import execute_query
    ids = f"({malsig_ids.strip()})" if not malsig_ids.strip().startswith("(") else malsig_ids.strip()
    await _emit(ctx, f"🌐 URLs for {ids}")
    try:
        rows = await execute_query("SPM_YARA_HITS", {"stime": str(_ago(days)),
            "etime": str(_now()), "malsig_id": ids, "offset": "0", "limit": "40000"})
        urls: dict = {}
        for r in rows:
            u = r.get("destination_url","")
            if not u: continue
            if u not in urls: urls[u] = {"url":u,"hits":0,"threat_name":"","last_seen":""}
            urls[u]["hits"] += int(r.get("total_hits",0))
            urls[u]["threat_name"] = r.get("threat_name") or urls[u]["threat_name"]
            urls[u]["last_seen"] = r.get("last_seen") or urls[u]["last_seen"]
        res = sorted(urls.values(), key=lambda x:x["hits"], reverse=True)
        return {"ok": True, "count": len(res), "urls": res[:100]}
    except Exception as e: return {"ok": False, "error": str(e)}

@mcp.tool(name="zfabric_signature_companies",
    description="Which companies are hit by signature(s). Customer impact analysis.")
async def zfabric_signature_companies(malsig_ids: str, days: int = 7, ctx: Context = None) -> dict:
    from client import execute_query
    ids = f"({malsig_ids.strip()})" if not malsig_ids.strip().startswith("(") else malsig_ids.strip()
    await _emit(ctx, f"🏢 Companies for {ids}")
    try:
        rows = await execute_query("SPM_YARA_HITS", {"stime": str(_ago(days)),
            "etime": str(_now()), "malsig_id": ids, "offset": "0", "limit": "40000"})
        co: dict = {}
        for r in rows:
            for cid in (r.get("associated_company_ids") or []):
                s = str(cid); co[s] = co.get(s,0) + int(r.get("total_hits",0))
        res = [{"company_id":k,"total_hits":v} for k,v in sorted(co.items(),key=lambda x:x[1],reverse=True)]
        return {"ok": True, "count": len(res), "companies": res[:100]}
    except Exception as e: return {"ok": False, "error": str(e)}

# ── IOT_HUNT tools ───────────────────────────────────────────

@mcp.tool(name="zfabric_iot_hunt",
    description="Hunt IoT/Linux malware downloads in production. Finds ELF + arch-specific filenames.")
async def zfabric_iot_hunt(days: int = 7, ctx: Context = None) -> dict:
    from client import execute_query
    await _emit(ctx, f"🔍 IoT hunt (last {days}d)")
    try:
        rows = await execute_query("IOT_HUNT", {"stime": str(_ago(days)), "etime": str(_now())})
        await _emit(ctx, f"✅ {len(rows)} records")
        return {"ok": True, "count": len(rows), "rows": rows[:200], "truncated": len(rows)>200}
    except Exception as e:
        await _warn(ctx, f"❌ {e}"); return {"ok": False, "error": str(e)}

@mcp.tool(name="zfabric_iot_hunt_hashes",
    description="Unique file hashes from IoT malware downloads. Find samples to download and analyse.")
async def zfabric_iot_hunt_hashes(days: int = 7, ctx: Context = None) -> dict:
    from client import execute_query
    await _emit(ctx, f"🔍 IoT hashes (last {days}d)")
    try:
        rows = await execute_query("IOT_HUNT", {"stime": str(_ago(days)), "etime": str(_now())})
        h: dict = {}
        for r in rows:
            md5 = r.get("hash") or r.get("ba_md5_checksum","")
            if not md5 or md5 == "00000000000000000000000000000000": continue
            if md5 not in h: h[md5] = {"hash":md5,"hits":0,"threat_name":"","filename":"","url":"","last_seen":""}
            h[md5]["hits"] += int(r.get("hits",1))
            for s,d in [("threat_name","threat_name"),("filename","filename"),
                        ("destination_url","url"),("last_seen","last_seen")]:
                if r.get(s): h[md5][d] = r[s]
        res = sorted(h.values(), key=lambda x:x["hits"], reverse=True)
        return {"ok": True, "count": len(res), "hashes": res[:100]}
    except Exception as e: return {"ok": False, "error": str(e)}

@mcp.tool(name="zfabric_iot_hunt_urls",
    description="C2/download URLs serving IoT malware, ranked by hit count.")
async def zfabric_iot_hunt_urls(days: int = 7, ctx: Context = None) -> dict:
    from client import execute_query
    await _emit(ctx, f"🌐 IoT URLs (last {days}d)")
    try:
        rows = await execute_query("IOT_HUNT", {"stime": str(_ago(days)), "etime": str(_now())})
        u: dict = {}
        for r in rows:
            url = r.get("destination_url","")
            if not url: continue
            if url not in u: u[url] = {"url":url,"hits":0,"threat_name":"","last_seen":""}
            u[url]["hits"] += int(r.get("hits",1))
            if r.get("threat_name"): u[url]["threat_name"] = r["threat_name"]
            if r.get("last_seen"): u[url]["last_seen"] = r["last_seen"]
        res = sorted(u.values(), key=lambda x:x["hits"], reverse=True)
        return {"ok": True, "count": len(res), "urls": res[:100]}
    except Exception as e: return {"ok": False, "error": str(e)}

# ── Generic ──────────────────────────────────────────────────

@mcp.tool(name="zfabric_raw_query",
    description="Execute any deployed ZFabric named query. params_json: JSON string of params.")
async def zfabric_raw_query(query_name: str, params_json: str, ctx: Context = None) -> dict:
    import json as _json
    from client import execute_query
    try: params = _json.loads(params_json)
    except _json.JSONDecodeError as e: return {"ok": False, "error": f"Bad JSON: {e}"}
    await _emit(ctx, f"🔧 {query_name}")
    try:
        rows = await execute_query(query_name, params)
        return {"ok": True, "count": len(rows), "rows": rows[:200], "truncated": len(rows)>200}
    except Exception as e:
        await _warn(ctx, f"❌ {e}"); return {"ok": False, "error": str(e)}

# ── Main ─────────────────────────────────────────────────────

def main():
    logger.info("ZFabric MCP starting on %s:%d", settings.mcp_host, settings.mcp_port)
    logger.info("Configured: %s", settings.configured)
    if "--stdio" in sys.argv:
        mcp.run(transport="stdio")
    elif "--sse" in sys.argv:
        mcp.run(transport="sse")
    else:
        logger.info("URL: http://localhost:%d/mcp", settings.mcp_port)
        mcp.run(transport="streamable-http")

if __name__ == "__main__":
    main()

