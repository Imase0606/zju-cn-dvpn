"""
本地 dVPN 虚拟网络集群编排器（Cluster Orchestrator）：
一键拉起完整的去中心化 VPN 实验拓扑：
- 1 个区块链控制平面（NodeRegistry + SessionEscrow + Reputation）
- 4 个异构去中心化服务/中继节点（不同延迟、价格与质押额）
- 1 个合规本地内网靶机服务器
- 1 个去中心化客户端（含本地 HTTP 代理网关）
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import quote

from dvpn.blockchain.contracts import DVPNControlPlane
from dvpn.net.client import DVPNClient
from dvpn.net.node import DVPNNode
from dvpn.net.target_server import LocalTargetServer


class DVPNCluster:
    """管理本地完整 dVPN 实验集群及其事件总线。"""

    def __init__(self) -> None:
        self.control_plane = DVPNControlPlane()
        self.target = LocalTargetServer(host="127.0.0.1", port=0)
        self.nodes: Dict[str, DVPNNode] = {}
        self.client: Optional[DVPNClient] = None

        self.packet_logs: Deque[Dict[str, Any]] = deque(maxlen=40)
        self.event_logs: Deque[Dict[str, Any]] = deque(maxlen=60)
        self.last_route: List[str] = []
        self.last_mode: str = "1-Hop"
        self.last_result: Optional[Dict[str, Any]] = None

        self.control_plane.chain.add_listener(self._on_event)

    def _on_event(self, event: Dict[str, Any]) -> None:
        etype = event.get("type", "")
        if etype == "PACKET_INSPECT":
            self.packet_logs.appendleft(event)
        else:
            self.event_logs.appendleft(event)

    async def start(self, proxy_port: int = 10808) -> None:
        self.control_plane.chain.start_validators()
        await self.target.start()

        specs = [
            ("Node-ZJU-East", "Hangzhou-Lab-A", "both", 0.40, 200.0, 120.0, 4.0),
            ("Node-ZJU-West", "Hangzhou-Lab-B", "both", 0.30, 150.0, 100.0, 12.0),
            ("Node-SH-Relay", "Shanghai-Edge", "both", 0.25, 180.0, 150.0, 18.0),
            ("Node-BJ-Backbone", "Beijing-Core", "both", 0.60, 250.0, 200.0, 30.0),
        ]
        for node_id, region, role, price, bw, stake, lat in specs:
            node = DVPNNode(
                node_id=node_id,
                control_plane=self.control_plane,
                host="127.0.0.1",
                port=0,
                region=region,
                role=role,
                price_per_mb=price,
                bandwidth_mbps=bw,
                stake=stake,
                artificial_latency_ms=lat,
                grace_window_bytes=64 * 1024,
                inspector_callback=self._on_event,
            )
            await node.start(initial_mint=300.0)
            self.nodes[node_id] = node

        self.client = DVPNClient(
            control_plane=self.control_plane,
            label="ZJU-Student-Client",
            initial_balance=500.0,
            receipt_interval_bytes=16 * 1024,
            event_callback=self._on_event,
        )
        try:
            await self.client.start_local_proxy(host="127.0.0.1", port=proxy_port)
        except OSError:
            await self.client.start_local_proxy(host="127.0.0.1", port=0)

    async def stop(self) -> None:
        if self.client:
            await self.client.stop_local_proxy()
        for n in self.nodes.values():
            await n.stop()
        await self.target.stop()
        self.control_plane.chain.close()

    async def send_demo_request(
        self,
        message: str = "Hello ZJU Computer Networks dVPN!",
        hops: int = 1,
        download_kb: int = 0,
    ) -> Dict[str, Any]:
        assert self.client is not None
        if download_kb > 0:
            path = f"/download?size={download_kb * 1024}"
        else:
            path = f"/echo?msg={quote(message)}"

        res = await self.client.http_request(
            self.target.host,
            self.target.port,
            path=path,
            hops=hops,
            auto_failover=True,
        )
        self.last_route = res["route"]
        self.last_mode = f"{hops}-Hop Onion" if hops == 2 else "1-Hop Direct"

        if download_kb > 0:
            body_preview = f"<Binary Payload: {res['body_bytes']} bytes received & verified>"
        else:
            try:
                body_preview = json.loads(res["body"].decode("utf-8"))
            except Exception:
                body_preview = res["body"].decode("utf-8", errors="replace")

        summary = {
            "ok": True,
            "mode": self.last_mode,
            "route": res["route"],
            "session_ids": res["session_ids"],
            "tunnel_bytes": res["tunnel_bytes"],
            "receipts_sent": res["receipts_sent"],
            "transfer_ms": res["transfer_ms"],
            "total_ms": res["total_ms"],
            "timings": res["timings"],
            "failover_events": res["failover_events"],
            "response": body_preview,
        }
        self.last_result = summary
        return summary

    async def toggle_node_crash(self, node_id: str) -> Dict[str, Any]:
        node = self.nodes.get(node_id)
        if not node:
            raise ValueError(f"Unknown node: {node_id}")
        if node.crashed:
            await node.recover()
            return {"node_id": node_id, "crashed": False}
        else:
            await node.simulate_crash()
            return {"node_id": node_id, "crashed": True}

    async def demo_failover(self, hops: int = 1) -> Dict[str, Any]:
        """一键演示：先令当前最优节点模拟宕机，客户端尝试连接时自动触发链上罚没与秒级重路由。"""
        assert self.client is not None
        ranked = await self.client.rank_nodes()
        if len(ranked) < hops + 1:
            raise RuntimeError("Need at least one backup healthy node for failover demo")

        primary_record = ranked[0].record
        primary_node = self.nodes[primary_record.node_id]
        await primary_node.simulate_crash()

        res = await self.client.http_request(
            self.target.host,
            self.target.port,
            path="/echo?msg=Auto-Failover-Recovery-Success!",
            hops=hops,
            preferred_route=[primary_record] if hops == 1 else [primary_record, ranked[1].record],
            auto_failover=True,
        )
        self.last_route = res["route"]
        self.last_mode = f"{hops}-Hop Failover"
        summary = {
            "ok": True,
            "crashed_primary": primary_record.node_id,
            "recovered_route": res["route"],
            "total_ms": res["total_ms"],
            "failover_events": res["failover_events"],
            "response": json.loads(res["body"].decode("utf-8")),
        }
        self.last_result = summary
        return summary

    async def demo_freeloader_attack(self) -> Dict[str, Any]:
        """一键演示：恶意客户端拒绝发送链下签名微支付凭证，节点在超额后自动触发熔断拦截。"""
        assert self.client is not None
        try:
            await self.client.http_request(
                self.target.host,
                self.target.port,
                path="/download?size=163840",  # 160 KB > 64 KB grace window
                hops=1,
                auto_failover=False,
                send_receipts=False,
            )
            return {"blocked": False, "detail": "Unexpectedly succeeded"}
        except Exception as exc:
            return {
                "blocked": True,
                "reason": str(exc),
                "message": "防白嫖机制生效：节点检测到未付流量超出宽限窗口，已立即熔断加密隧道！",
            }

    def get_dashboard_state(self) -> Dict[str, Any]:
        snap = self.control_plane.get_snapshot()
        node_runtime = {}
        for nid, node in self.nodes.items():
            node_runtime[nid] = {
                "crashed": node.crashed,
                "port": node.port,
                "artificial_latency_ms": node.artificial_latency_ms,
                "total_bytes_forwarded": node.total_bytes_forwarded,
                "settled_sessions": node.settled_sessions,
                "blocked_freeloaders": node.blocked_freeloaders,
                "balance": self.control_plane.chain.get_balance(node.identity.address),
            }

        for n in snap["nodes"]:
            rt = node_runtime.get(n["node_id"], {})
            n.update(rt)

        return {
            "timestamp": time.time(),
            "client": {
                "label": self.client.identity.label if self.client else "",
                "address": self.client.identity.address if self.client else "",
                "balance": (
                    self.control_plane.chain.get_balance(self.client.identity.address)
                    if self.client
                    else 0.0
                ),
                "proxy_endpoint": (
                    f"http://127.0.0.1:{self.client.proxy_port}" if self.client else ""
                ),
            },
            "target": {
                "endpoint": f"http://{self.target.host}:{self.target.port}",
                "request_count": self.target.request_count,
            },
            "last_route": self.last_route,
            "last_mode": self.last_mode,
            "last_result": self.last_result,
            "chain_stats": snap["chain_stats"],
            "nodes": snap["nodes"],
            "escrows": snap["escrows"],
            "recent_blocks": snap["recent_blocks"],
            "packet_logs": list(self.packet_logs)[:18],
            "event_logs": list(self.event_logs)[:20],
        }
