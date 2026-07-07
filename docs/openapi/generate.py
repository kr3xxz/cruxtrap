"""Generate static OpenAPI spec + HTML documentation."""

import json
import os
import sys
from pathlib import Path

DOCS_DIR = Path(__file__).parent


def _generate_fallback_schema() -> dict:
    """Generate a representative OpenAPI schema from known routers."""
    routers = {
        "attacks": {
            "GET /api/attacks": "List attack events",
            "GET /api/attacks/{id}": "Get attack event detail",
            "GET /api/attacks/summary": "Get attack summary stats",
            "GET /api/attacks/timeline": "Get attack timeline data",
            "GET /api/attacks/types": "Get attack type distribution",
        },
        "sessions": {
            "GET /api/sessions": "List sessions",
            "GET /api/sessions/{id}": "Get session detail",
            "GET /api/sessions/{id}/export": "Export session (jsonl/csv)",
            "DELETE /api/sessions/{id}": "Delete session",
        },
        "attackers": {
            "GET /api/attackers": "List attackers",
            "GET /api/attackers/{ip}": "Get attacker detail",
            "DELETE /api/attackers/{ip}": "Delete attacker",
        },
        "dashboard": {
            "GET /api/dashboard/summary": "Dashboard summary stats",
            "GET /api/dashboard/honeypots": "Honeypot status overview",
            "GET /api/dashboard/overview": "Enterprise overview data",
        },
        "ml": {
            "GET /api/ml/model-info": "ML model info and status",
            "POST /api/ml/predict": "Predict attack type from event",
            "GET /api/ml/feature-importance": "Feature importance scores",
        },
        "threat-intel": {
            "GET /api/threat-intel/feed": "Threat intel feed",
            "GET /api/threat-intel/stix": "STIX 2.1 feed",
        },
        "correlation": {
            "GET /api/correlation/cross-ip": "Cross-IP correlations",
        },
        "canary": {
            "GET /api/canary/tokens": "List canary tokens",
            "GET /api/canary/events": "Canary trigger events",
        },
        "blocking": {
            "GET /api/blocked-ips": "List blocked IPs",
            "POST /api/blocked-ips": "Block an IP",
            "DELETE /api/blocked-ips/{ip}": "Unblock an IP",
        },
        "reputation": {
            "GET /api/reputation/top": "Top attacker reputations",
            "GET /api/reputation/{ip}": "Check IP reputation",
        },
        "forecast": {
            "GET /api/forecast": "Attack volume forecast",
        },
        "federation": {
            "GET /api/federation/peers": "List federation peers",
            "POST /api/federation/peers": "Add federation peer",
            "DELETE /api/federation/peers/{id}": "Remove federation peer",
        },
        "payloads": {
            "GET /api/payloads": "List payload samples",
            "GET /api/payloads/stats": "Payload statistics",
            "GET /api/payloads/iocs": "Extracted IOCs",
        },
        "geo": {
            "GET /api/geo/heatmap": "Geo heatmap data",
        },
        "waf": {
            "GET /api/waf/stats": "WAF statistics",
            "GET /api/waf/blocked": "WAF blocked requests",
        },
        "investigation": {
            "GET /api/enterprise/dossier/{ip}": "Attacker dossier",
            "GET /api/enterprise/story/{session_id}": "Attack story",
            "GET /api/enterprise/timeline/{session_id}": "Investigation timeline",
            "GET /api/enterprise/evidence/{session_id}": "Session evidence",
            "GET /api/enterprise/summary/{session_id}": "Session summary",
            "GET /api/enterprise/graph/{ip}": "Attacker relationship graph",
            "GET /api/enterprise/attack-path/{session_id}": "Attack path visualization",
        },
        "iocs": {
            "GET /api/enterprise/iocs": "IOC explorer",
            "GET /api/enterprise/iocs/stats": "IOC statistics",
        },
        "threat-platform": {
            "GET /api/enterprise/threat-dashboard": "Threat intelligence dashboard",
            "POST /api/enterprise/malware/analyze": "Malware analysis",
            "GET /api/enterprise/gap-analysis": "Detection gap analysis",
            "POST /api/enterprise/search/natural": "Natural language search",
            "POST /api/enterprise/summaries/generate": "Generate threat summaries",
            "GET /api/enterprise/overview": "Enterprise overview",
            "GET /api/enterprise/reputation/{ip}/full": "Enhanced reputation check",
            "GET /api/enterprise/forecast/detailed": "Detailed forecast",
            "GET /api/enterprise/federation/dashboard": "Federation dashboard",
            "GET /api/enterprise/canary/dashboard": "Canary dashboard",
            "GET /api/enterprise/search": "Enterprise search",
            "POST /api/enterprise/reports/generate": "Generate SOC reports",
            "GET /api/enterprise/playbook/generate": "Generate SOC playbook",
            "GET /api/enterprise/runbook/generate": "Generate incident runbook",
        },
        "enterprise": {
            "GET /api/enterprise/correlations": "Cross-session correlations",
            "GET /api/enterprise/correlations/{session_id}": "Correlations for session",
            "GET /api/enterprise/campaigns": "Campaign clusters",
            "GET /api/enterprise/campaigns/{id}": "Campaign detail",
            "GET /api/enterprise/threat-intel/current": "Current threat intel",
            "GET /api/enterprise/threat-intel/history": "Threat intel history",
            "GET /api/enterprise/threat-intel/export": "Export threat intel",
            "GET /api/enterprise/deception-detection": "Deception detection list",
            "GET /api/enterprise/deception-detection/{session_id}": "Session deception detection",
            "POST /api/enterprise/replay": "Trigger session replay",
            "GET /api/enterprise/replay/test-cases": "Replay test cases",
            "GET /api/enterprise/cruxdr/status": "CruXDR integration status",
            "POST /api/enterprise/cruxdr/validate-sigma": "Validate Sigma rules",
        },
    }

    paths = {}
    tag_objs = []

    for tag_name, endpoints in routers.items():
        tag_objs.append(
            {
                "name": tag_name,
                "description": f"{tag_name.replace('_', ' ').title()} endpoints",
            }
        )
        for method_path, desc in endpoints.items():
            method, path = method_path.split(" ", 1)
            method_lower = method.lower()
            paths.setdefault(path, {})[method_lower] = {
                "summary": desc.split(" - ")[-1],
                "description": desc,
                "tags": [tag_name],
                "responses": {
                    "200": {"description": "Successful response"},
                    "503": {"description": "Service unavailable (DB/ML not connected)"},
                },
                "security": [{"APIKeyHeader": []}],
            }

    schema = {
        "openapi": "3.1.0",
        "info": {
            "title": "CRUXTRAP API",
            "version": "1.0.0",
            "description": "REST API for the CRUXTRAP distributed honeypot platform. Provides programmatic access to attack events, ML predictions, threat intelligence, and enterprise security analytics.",
        },
        "servers": [
            {"url": "http://localhost:8000", "description": "Local development"}
        ],
        "tags": tag_objs,
        "paths": paths,
        "components": {
            "securitySchemes": {
                "APIKeyHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-API-Key",
                    "description": "API key for authenticated endpoints. Set via API_KEY env var.",
                }
            }
        },
    }
    return schema


def main():
    schema = None

    # Try to import the real FastAPI app
    try:
        os.environ["API_KEY_REQUIRED"] = "false"
        os.environ["RATE_LIMIT_ENABLED"] = "false"

        # Mock optional heavy dependencies
        import types

        for mod_name in [
            "asyncpg",
            "redis",
            "xgboost",
            "sklearn",
            "prometheus_client",
            "slowapi",
            "shap",
            "joblib",
            "numpy",
            "pandas",
        ]:
            if mod_name not in sys.modules:
                sys.modules[mod_name] = types.ModuleType(mod_name)

        sys.path.insert(0, str(Path(__file__).parent.parent.parent))
        from api.main import app

        schema = app.openapi()
        print("Generated schema from live FastAPI app")
    except Exception as e:
        print(f"Live generation failed ({e}), using fallback schema")

    if schema is None:
        schema = _generate_fallback_schema()

    # Write JSON spec
    spec_path = DOCS_DIR / "openapi.json"
    with open(spec_path, "w") as f:
        json.dump(schema, f, indent=2)
    print(f"Wrote {spec_path}")

    # Generate ReDoc HTML
    html = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CRUXTRAP API Reference</title>
  <style>
    body { margin: 0; padding: 0; background: #0f172a; }
    redoc { display: block; }
  </style>
</head>
<body>
  <redoc spec-url='openapi.json'></redoc>
  <script src="https://cdn.redoc.ly/redoc/latest/bundles/redoc.standalone.js"></script>
  <script>
    Redoc.init('openapi.json', {
      theme: {
        colors: { primary: { main: '#38bdf8' } },
        rightPanel: { backgroundColor: '#1e293b' },
        sidebar: { backgroundColor: '#0f172a', textColor: '#94a3b8' }
      },
      scrollYOffset: 0,
      hideDownloadButton: false,
      showExtensions: true,
    }, document.querySelector('redoc'));
  </script>
</body>
</html>"""

    html_path = DOCS_DIR / "index.html"
    with open(html_path, "w") as f:
        f.write(html)
    print(f"Wrote {html_path}")
    print("Open docs/openapi/index.html in a browser to view the API reference.")


if __name__ == "__main__":
    main()
