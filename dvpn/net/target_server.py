"""
合规本地内网靶机服务器（Local Intranet Target Server）：
用于在本机/局域网虚拟拓扑内安全测试 dVPN 加密隧道转发、出口 IP 隐匿效果与带宽吞吐量，
严格遵守课程大纲合规要求，不访问外部违规资源。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Optional
from urllib.parse import parse_qs, urlparse


class LocalTargetServer:
    """轻量级异步 HTTP 靶机服务（支持 /、/echo、/download、/upload）。"""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self._server: Optional[asyncio.AbstractServer] = None
        self.request_count = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        try:
            header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except Exception:
            writer.close()
            return

        try:
            header_text = header_bytes.decode("utf-8", errors="replace")
            lines = header_text.split("\r\n")
            req_line = lines[0].split(" ")
            method = req_line[0]
            raw_path = req_line[1] if len(req_line) > 1 else "/"

            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            content_len = int(headers.get("content-length", "0"))
            body = b""
            if content_len > 0:
                body = await asyncio.wait_for(reader.readexactly(content_len), timeout=30.0)

            self.request_count += 1
            parsed = urlparse(raw_path)
            qs = parse_qs(parsed.query)

            if parsed.path == "/download":
                size = min(int(qs.get("size", ["65536"])[0]), 20 * 1024 * 1024)
                chunk = (b"DVPN_BENCHMARK_PAYLOAD_0123456789ABCDEF" * ((size // 39) + 1))[:size]
                resp_head = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/octet-stream\r\n"
                    f"Content-Length: {len(chunk)}\r\n"
                    f"X-Target-Peer: {peer[0]}:{peer[1]}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("utf-8")
                writer.write(resp_head + chunk)
                await writer.drain()
                return

            if parsed.path == "/upload":
                payload = {
                    "status": "ok",
                    "received_bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "observed_source": f"{peer[0]}:{peer[1]}",
                    "timestamp": time.time(),
                }
            elif parsed.path == "/echo":
                msg = qs.get("msg", ["Hello dVPN"])[0]
                payload = {
                    "status": "ok",
                    "echo": msg,
                    "observed_source": f"{peer[0]}:{peer[1]}",
                    "request_seq": self.request_count,
                    "server_note": "ZJU Computer Networks Compliant Intranet Target",
                    "timestamp": time.time(),
                }
            else:
                payload = {
                    "status": "ok",
                    "service": "dVPN-Intranet-Target",
                    "observed_source": f"{peer[0]}:{peer[1]}",
                    "request_seq": self.request_count,
                    "timestamp": time.time(),
                }

            resp_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            resp = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: application/json; charset=utf-8\r\n"
                f"Content-Length: {len(resp_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8") + resp_body
            writer.write(resp)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
