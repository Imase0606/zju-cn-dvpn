"""
轻量级异步 Web Dashboard 服务器（零外部框架依赖，纯 asyncio HTTP）：
提供静态控制台界面与 REST API 供课堂 15 分钟现场 Demo 实时操控。
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, Optional

from .cluster import DVPNCluster

STATIC_DIR = Path(__file__).parent / "static"


class DashboardServer:
    """内置异步 HTTP 控制台服务器。"""

    def __init__(self, cluster: DVPNCluster, host: str = "127.0.0.1", port: int = 8080):
        self.cluster = cluster
        self.host = host
        self.port = port
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_http, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        content_type: str,
        body: bytes,
    ) -> None:
        reason = {200: "OK", 400: "Bad Request", 404: "Not Found", 500: "Internal Server Error"}.get(
            status, "OK"
        )
        headers = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Access-Control-Allow-Origin: *\r\n"
            f"Cache-Control: no-store\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        writer.write(headers + body)
        await writer.drain()

    async def _send_json(self, writer: asyncio.StreamWriter, data: Any, status: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        await self._send_response(writer, status, "application/json; charset=utf-8", raw)

    async def _handle_http(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            lines = head_bytes.decode("utf-8", errors="replace").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            clen = int(headers.get("content-length", "0"))
            body_bytes = b""
            if clen > 0:
                body_bytes = await asyncio.wait_for(reader.readexactly(clen), timeout=10.0)

            payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            clean_path = path.split("?", 1)[0]

            if method == "GET" and clean_path in ("/", "/index.html"):
                html = (STATIC_DIR / "index.html").read_bytes()
                await self._send_response(writer, 200, "text/html; charset=utf-8", html)
            elif method == "GET" and clean_path == "/api/state":
                await self._send_json(writer, self.cluster.get_dashboard_state())
            elif method == "POST" and clean_path == "/api/request":
                res = await self.cluster.send_demo_request(
                    message=str(payload.get("message", "Hello ZJU dVPN!")),
                    hops=int(payload.get("hops", 1)),
                    download_kb=int(payload.get("download_kb", 0)),
                )
                await self._send_json(writer, res)
            elif method == "POST" and clean_path == "/api/failover":
                res = await self.cluster.demo_failover(hops=int(payload.get("hops", 1)))
                await self._send_json(writer, res)
            elif method == "POST" and clean_path == "/api/freeloader":
                res = await self.cluster.demo_freeloader_attack()
                await self._send_json(writer, res)
            elif method == "POST" and clean_path == "/api/node/toggle":
                res = await self.cluster.toggle_node_crash(str(payload["node_id"]))
                await self._send_json(writer, res)
            else:
                await self._send_json(writer, {"error": "Not found"}, status=404)
        except Exception as exc:
            try:
                await self._send_json(writer, {"ok": False, "error": str(exc)}, status=500)
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
