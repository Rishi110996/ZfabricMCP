"""Tests for ZFabric MCP server."""
import asyncio
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


def test_config_loads():
    from config import settings
    assert hasattr(settings, "zfabric_client_id")
    assert hasattr(settings, "mcp_port")
    assert settings.mcp_port == 8766


def test_server_creates():
    from server import mcp
    assert mcp.name == "ZFabric"


def test_all_tools_registered():
    from server import mcp
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    expected = {
        "zfabric_signature_hits", "zfabric_signature_urls",
        "zfabric_signature_companies",
        "zfabric_iot_hunt", "zfabric_iot_hunt_hashes", "zfabric_iot_hunt_urls",
        "zfabric_raw_query",
    }
    missing = expected - names
    assert not missing, f"Missing: {missing}"


def test_tool_count():
    from server import mcp
    tools = asyncio.run(mcp.list_tools())
    assert len(tools) == 7, f"Expected 7 tools, got {len(tools)}"
