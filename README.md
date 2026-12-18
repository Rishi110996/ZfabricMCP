# ZFabric MCP

MCP server for querying Zscaler ZFabric production web logs.

## Tools (7)

| Tool | Query | Purpose |
|---|---|---|
| `zfabric_signature_hits` | SPM_YARA_HITS | Hit counts per malsig_id |
| `zfabric_signature_urls` | SPM_YARA_HITS | C2 URLs caught by signatures |
| `zfabric_signature_companies` | SPM_YARA_HITS | Customer impact per signature |
| `zfabric_iot_hunt` | IOT_HUNT | IoT/Linux malware downloads |
| `zfabric_iot_hunt_hashes` | IOT_HUNT | Unique sample hashes |
| `zfabric_iot_hunt_urls` | IOT_HUNT | C2 download URLs |
| `zfabric_raw_query` | Any | Execute any deployed named query |

## Setup

```bash
python -m venv venv
source venv/bin/activate
pip install -e .
cp .env.example .env
# Edit .env — add private key path, kid, client_id
cp /path/to/your_private.key .
python server.py
```

## OpenWebUI

- **URL:** `http://localhost:8766/mcp`
- **Transport:** Streamable HTTP
- **API Key:** *(blank)*
