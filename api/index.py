"""Vercel Serverless Function hợp nhất phục vụ Demo Web (/, /api/config, /api/run)."""

from http import HTTPStatus
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from demo.web_app import DemoWebHandler, HTML_PAGE, _get_public_config


class handler(DemoWebHandler):
    audit_path = Path("/tmp/audit_log.jsonl")

    def _resolve_endpoint(self) -> tuple[str, str]:
        parsed = urlparse(self.path)
        endpoint = parse_qs(parsed.query).get("endpoint", [""])[0]
        return parsed.path, endpoint

    def do_GET(self) -> None:
        clean_path, endpoint = self._resolve_endpoint()
        if endpoint == "config" or clean_path == "/api/config":
            self._send_json(HTTPStatus.OK, _get_public_config())
            return
        self._send_html(HTML_PAGE)

    def do_POST(self) -> None:
        clean_path, endpoint = self._resolve_endpoint()
        if endpoint == "run" or clean_path in ("/api/run", "/api/index"):
            self.path = "/api/run"
        super().do_POST()
