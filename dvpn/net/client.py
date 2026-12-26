"""
dVPN 去中心化客户端（Decentralized VPN Client）：
1. 从区块链控制平面无中心化发现活跃节点，并发 PING 探测实测 RTT
2. 基于综合 QoS 效用函数（链上信誉 + 实测延迟 + 节点单价）进行智能选路
3. 支持 1-Hop 高速加密隧道 与 2-Hop 双层洋葱隐私隧道（Client -> Relay -> Exit -> Target）
4. 自动在链上锁定会话押金（Escrow），数据转发期间周期性发送链下 Ed25519 签名微支付凭证
5. 内置自动故障检测与秒级重路由（Auto-Failover）+ 本地 HTTP 代理网关
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from dvpn.blockchain.contracts import DVPNControlPlane
from dvpn.blockchain.validators import QuorumError
from dvpn.blockchain.models import (
    BandwidthReceipt,
    Identity,
    NodeRecord,
    canonical_json,
    verify_ed25519_signature,
)
from dvpn.net.crypto import EphemeralX25519, TunnelCipher, derive_session_keys
from dvpn.net.node import FLAG_TARGET_EOF
from dvpn.net.protocol import (
    AsyncByteChannel,
    Frame,
    FrameType,
    TCPByteChannel,
    read_frame,
    write_frame,
)


@dataclass
class ScoredNode:
    record: NodeRecord
    rtt_ms: float
    utility_score: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.record.node_id,
            "address": self.record.address,
            "region": self.record.region,
            "role": self.record.role,
            "reputation": self.record.reputation,
            "price_per_mb": self.record.price_per_mb,
            "rtt_ms": round(self.rtt_ms, 2),
            "utility_score": round(self.utility_score, 4),
        }


class EncryptedHopChannel:
    """
    封装单个加密跳（Encrypted Hop），同时实现 AsyncByteChannel 接口，
    使得 2-Hop 洋葱路由可以直接在 Hop-1 加密通道之上嵌套运行 Hop-2 握手与加密帧！
    """

    def __init__(
        self,
        transport: AsyncByteChannel,
        cipher: TunnelCipher,
        session_id: int,
        client_identity: Identity,
        provider_record: NodeRecord,
        receipt_interval_bytes: int = 32 * 1024,
        send_receipts: bool = True,
    ):
        self.transport = transport
        self.cipher = cipher
        self.session_id = session_id
        self.client_identity = client_identity
        self.provider_record = provider_record
        self.receipt_interval_bytes = receipt_interval_bytes
        self.send_receipts = send_receipts

        self._write_lock = asyncio.Lock()
        self._recv_buf = bytearray()
        self.target_eof = False
        self.total_bytes = 0
        self._receipted_bytes = 0
        self._receipt_nonce = 0
        self.receipts_sent = 0
        self.closed = False

    async def _maybe_send_receipt(self, force: bool = False) -> Optional[BandwidthReceipt]:
        if not self.send_receipts:
            return None
        delta = self.total_bytes - self._receipted_bytes
        if not force and delta < self.receipt_interval_bytes:
            return None
        if self.total_bytes == 0 and self._receipt_nonce > 0:
            return None

        self._receipt_nonce += 1
        self._receipted_bytes = self.total_bytes
        amount_due = round(
            (self.total_bytes / (1024 * 1024)) * self.provider_record.price_per_mb, 8
        )
        rcpt = BandwidthReceipt(
            session_id=self.session_id,
            client_addr=self.client_identity.address,
            provider_addr=self.provider_record.address,
            total_bytes=self.total_bytes,
            amount_due=amount_due,
            nonce=self._receipt_nonce,
        ).sign_with(self.client_identity)

        async with self._write_lock:
            await write_frame(
                self.transport,
                Frame.from_json(FrameType.RECEIPT, self.session_id, rcpt.to_dict()),
            )
        self.receipts_sent += 1
        return rcpt

    async def write_bytes(self, data: bytes) -> None:
        """分段加密写入隧道数据，并在达到计量阈值时附带链下微支付凭证。"""
        offset = 0
        chunk_size = 32768
        while offset < len(data):
            piece = data[offset : offset + chunk_size]
            offset += len(piece)
            async with self._write_lock:
                seq, ct = self.cipher.encrypt(piece, int(FrameType.DATA))
                await write_frame(
                    self.transport, Frame(FrameType.DATA, self.session_id, seq, ct)
                )
            self.total_bytes += len(piece)
            await self._maybe_send_receipt(force=False)

    async def _read_next_frame_chunk(self, timeout: float = 15.0) -> bytes:
        """直接从底层 transport 读取并解密下一帧隧道数据（绕过 _recv_buf 缓存）。"""
        if self.target_eof:
            return b""

        while True:
            frame = await asyncio.wait_for(read_frame(self.transport), timeout=timeout)
            if frame.frame_type == FrameType.DATA:
                plain = self.cipher.decrypt(frame.seq_num, frame.payload, int(FrameType.DATA))
                if frame.flags & FLAG_TARGET_EOF:
                    self.target_eof = True
                    return b""
                self.total_bytes += len(plain)
                await self._maybe_send_receipt(force=False)
                return plain
            elif frame.frame_type == FrameType.ERROR:
                err = frame.payload_json()
                raise RuntimeError(f"dVPN Node Error: {err.get('error')} - {err.get('detail', '')}")
            elif frame.frame_type == FrameType.CLOSE:
                self.target_eof = True
                return b""
            elif frame.frame_type == FrameType.PONG:
                continue

    async def read_chunk(self, timeout: float = 15.0) -> bytes:
        """读取并解密下一帧隧道数据，若对端返回 TARGET_EOF 则返回 b''。"""
        if self._recv_buf:
            out = bytes(self._recv_buf)
            self._recv_buf.clear()
            return out
        return await self._read_next_frame_chunk(timeout=timeout)

    async def read_exact(self, n: int) -> bytes:
        """满足 AsyncByteChannel 接口，供外层洋葱隧道嵌套内层帧解析。"""
        while len(self._recv_buf) < n:
            chunk = await self._read_next_frame_chunk()
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(self._recv_buf), n)
            self._recv_buf.extend(chunk)
        out = bytes(self._recv_buf[:n])
        del self._recv_buf[:n]
        return out

    async def send_eof_to_target(self) -> None:
        async with self._write_lock:
            seq, ct = self.cipher.encrypt(b"", int(FrameType.DATA))
            await write_frame(
                self.transport,
                Frame(FrameType.DATA, self.session_id, seq, ct, flags=FLAG_TARGET_EOF),
            )

    async def close(self, close_transport: bool = True) -> None:
        """发送最终链下微支付凭证与 CLOSE 帧，等待节点完成链上结算回执后再关闭底层传输。"""
        if self.closed:
            return
        self.closed = True
        try:
            await self._maybe_send_receipt(force=True)
            async with self._write_lock:
                await write_frame(
                    self.transport,
                    Frame(FrameType.CLOSE, self.session_id, 0, b""),
                )
            # 等待服务端完成链上结算后的 CLOSE-ACK（最多 1 秒，兼容宕机场景）
            deadline = time.perf_counter() + 1.0
            while time.perf_counter() < deadline:
                rem = max(0.05, deadline - time.perf_counter())
                frame = await asyncio.wait_for(read_frame(self.transport), timeout=rem)
                if frame.frame_type in (FrameType.CLOSE, FrameType.ERROR):
                    break
        except Exception:
            pass
        if close_transport:
            await self.transport.close()


class DVPNClient:
    """去中心化 VPN 客户端：智能选路、单/双跳洋葱建连、自动故障切换、本地 HTTP 代理。"""

    def __init__(
        self,
        control_plane: DVPNControlPlane,
        label: str = "Client-Alpha",
        initial_balance: float = 500.0,
        receipt_interval_bytes: int = 32 * 1024,
        event_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.identity = Identity(label=label)
        self.control_plane = control_plane
        self.receipt_interval_bytes = receipt_interval_bytes
        self.event_callback = event_callback
        self.control_plane.chain.mint(self.identity.address, initial_balance)

        self._proxy_server: Optional[asyncio.AbstractServer] = None
        self.proxy_port: int = 0
        self.default_hops: int = 1

    def _emit(self, event: Dict[str, Any]) -> None:
        if self.event_callback:
            try:
                self.event_callback(event)
            except Exception:
                pass

    # ---------- 节点发现与 QoS 智能路由 ----------

    async def probe_node_rtt(self, node: NodeRecord, timeout: float = 1.5) -> Optional[float]:
        """向节点发送 PING 帧并测量真实往返延迟（ms）。"""
        t0 = time.perf_counter()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(node.host, node.port), timeout=timeout
            )
            ch = TCPByteChannel(reader, writer)
            await write_frame(ch, Frame(FrameType.PING, 0, 0, b""))
            resp = await asyncio.wait_for(read_frame(ch), timeout=timeout)
            if resp.frame_type != FrameType.PONG:
                return None
            return (time.perf_counter() - t0) * 1000.0
        except Exception:
            return None
        finally:
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    async def rank_nodes(
        self,
        role: Optional[str] = None,
        exclude_addresses: Optional[set[str]] = None,
    ) -> List[ScoredNode]:
        """
        从区块链发现所有活跃节点，并发探测 RTT，按 QoS 综合效用函数打分排序：
        Utility = 0.45 * Norm(Reputation) + 0.35 * (1 - Norm(RTT)) + 0.20 * (1 - Norm(Price))
        """
        candidates = self.control_plane.discover_nodes(role=role, active_only=True)
        if exclude_addresses:
            candidates = [n for n in candidates if n.address not in exclude_addresses]
        if not candidates:
            return []

        rtts = await asyncio.gather(*(self.probe_node_rtt(n) for n in candidates))
        reachable: List[Tuple[NodeRecord, float]] = [
            (n, rtt) for n, rtt in zip(candidates, rtts) if rtt is not None
        ]
        if not reachable:
            return []

        max_rtt = max(r for _, r in reachable) or 1.0
        max_price = max(n.price_per_mb for n, _ in reachable) or 1.0

        scored: List[ScoredNode] = []
        for n, rtt in reachable:
            norm_rep = min(1.0, max(0.0, n.reputation / 100.0))
            norm_rtt = rtt / max_rtt if max_rtt > 0 else 0.0
            norm_price = n.price_per_mb / max_price if max_price > 0 else 0.0
            score = 0.45 * norm_rep + 0.35 * (1.0 - norm_rtt) + 0.20 * (1.0 - norm_price)
            scored.append(ScoredNode(record=n, rtt_ms=rtt, utility_score=score))

        scored.sort(key=lambda s: -s.utility_score)
        return scored

    # ---------- 单跳握手与多跳洋葱嵌套建立 ----------

    async def _establish_hop(
        self,
        transport: AsyncByteChannel,
        provider: NodeRecord,
        connect_host: str,
        connect_port: int,
        mode: str = "exit",
        deposit: float = 5.0,
        send_receipts: bool = True,
    ) -> Tuple[EncryptedHopChannel, Dict[str, float]]:
        """
        在指定底层传输通道（原始 TCP 或外层洋葱加密通道）上完成：
        1. 链上锁定押金（Escrow）
        2. X25519 + Ed25519 1-RTT 双向认证握手（锚定链上注册公钥）
        3. 发送加密 CONNECT 指令打通目标链路
        """
        t_escrow0 = time.perf_counter()
        escrow_res = self.control_plane.open_session_escrow(
            self.identity, provider.address, deposit=deposit
        )
        session_id = int(escrow_res["session_id"])
        t_escrow_ms = (time.perf_counter() - t_escrow0) * 1000.0

        t_hs0 = time.perf_counter()
        try:
            cipher = await self._handshake(
                transport, provider, session_id, connect_host, connect_port, mode
            )
        except (Exception, asyncio.CancelledError):
            escrow = self.control_plane.escrows[session_id]
            if escrow.status == "OPEN" and not escrow.accepted:
                self.control_plane.refund_session(self.identity, session_id)
            raise

        hop = EncryptedHopChannel(
            transport=transport,
            cipher=cipher,
            session_id=session_id,
            client_identity=self.identity,
            provider_record=provider,
            receipt_interval_bytes=self.receipt_interval_bytes,
            send_receipts=send_receipts,
        )
        return hop, {"escrow_ms": t_escrow_ms, "handshake_ms": (time.perf_counter() - t_hs0) * 1000}

    async def _handshake(
        self, transport: AsyncByteChannel, provider: NodeRecord, session_id: int,
        connect_host: str, connect_port: int, mode: str,
    ) -> TunnelCipher:
        client_eph = EphemeralX25519()
        init_ts = time.time()
        init_unsigned = canonical_json(
            {
                "session_id": session_id,
                "client_addr": self.identity.address,
                "client_pubkey": self.identity.public_hex,
                "eph_pub": client_eph.public_hex,
                "provider_addr": provider.address,
                "timestamp": round(init_ts, 6),
            }
        )
        client_sig = self.identity.sign_hex(init_unsigned)

        init_frame = Frame.from_json(
            FrameType.HANDSHAKE_INIT,
            session_id=session_id,
            data={
                "session_id": session_id,
                "client_addr": self.identity.address,
                "client_pubkey": self.identity.public_hex,
                "eph_pub": client_eph.public_hex,
                "timestamp": init_ts,
                "signature": client_sig,
            },
        )
        await write_frame(transport, init_frame)

        resp_frame = await asyncio.wait_for(read_frame(transport), timeout=5.0)
        if resp_frame.frame_type == FrameType.ERROR:
            raise RuntimeError(f"Handshake rejected: {resp_frame.payload_json()}")
        if resp_frame.frame_type != FrameType.HANDSHAKE_RESP:
            raise RuntimeError(f"Unexpected handshake response frame: {resp_frame.frame_type}")

        resp_data = resp_frame.payload_json()
        server_eph_pub = str(resp_data["eph_pub"])
        server_sig = str(resp_data["signature"])

        # 关键安全校验：使用区块链账本上存储的 provider.public_key 验签，防御中间人攻击！
        resp_unsigned = canonical_json(
            {
                "session_id": session_id,
                "provider_addr": provider.address,
                "provider_pubkey": provider.public_key,
                "eph_pub": server_eph_pub,
                "client_eph_pub": client_eph.public_hex,
            }
        )
        if not verify_ed25519_signature(provider.public_key, resp_unsigned, server_sig):
            raise RuntimeError("MITM Alert: Provider Ed25519 signature failed blockchain key check!")

        shared_secret = client_eph.exchange(server_eph_pub)
        transcript_hash = hashlib.sha256(init_unsigned + resp_unsigned).digest()
        c2s_key, s2c_key = derive_session_keys(shared_secret, session_id, transcript_hash)
        cipher = TunnelCipher(send_key=c2s_key, recv_key=s2c_key, session_id=session_id)

        # 发送加密 CONNECT 指令
        cmd_plain = json.dumps(
            {"cmd": "CONNECT", "host": connect_host, "port": connect_port, "mode": mode}
        ).encode("utf-8")
        seq, ct = cipher.encrypt(cmd_plain, int(FrameType.DATA))
        await write_frame(transport, Frame(FrameType.DATA, session_id, seq, ct))

        ack_frame = await asyncio.wait_for(read_frame(transport), timeout=5.0)
        if ack_frame.frame_type != FrameType.DATA:
            raise RuntimeError("Tunnel CONNECT failed")
        ack_plain = cipher.decrypt(ack_frame.seq_num, ack_frame.payload, int(FrameType.DATA))
        ack_obj = json.loads(ack_plain.decode("utf-8"))
        if ack_obj.get("status") != "CONNECTED":
            raise RuntimeError(f"Unexpected CONNECT response: {ack_obj}")

        return cipher

    async def open_tunnel(
        self,
        target_host: str,
        target_port: int,
        hops: int = 1,
        preferred_route: Optional[List[NodeRecord]] = None,
        exclude_addresses: Optional[set[str]] = None,
        send_receipts: bool = True,
    ) -> Tuple[EncryptedHopChannel, List[EncryptedHopChannel], Dict[str, Any]]:
        """
        打开 1-Hop（高速单跳）或 2-Hop（双层洋葱隐私路由）加密隧道。
        返回 (最内层通道, 所有跳列表[从外到内], 路由与耗时元数据)。
        """
        t_discover0 = time.perf_counter()
        if preferred_route is not None:
            route = preferred_route
            ranked_info = [
                {"node_id": n.node_id, "reputation": n.reputation, "price_per_mb": n.price_per_mb}
                for n in route
            ]
        else:
            ranked = await self.rank_nodes(exclude_addresses=exclude_addresses)
            if len(ranked) < hops:
                raise RuntimeError(
                    f"Not enough reachable dVPN nodes: need {hops}, found {len(ranked)}"
                )
            route = [s.record for s in ranked[:hops]]
            ranked_info = [s.to_dict() for s in ranked]
        t_discover_ms = (time.perf_counter() - t_discover0) * 1000.0

        hop_channels: List[EncryptedHopChannel] = []
        timings = {"discover_ms": t_discover_ms, "escrow_ms": 0.0, "handshake_ms": 0.0}

        if hops not in (1, 2) or len(route) != hops:
            raise ValueError("Expected one or two hops and a matching route")
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(route[0].host, route[0].port), timeout=5.0
        )
        transport = TCPByteChannel(reader, writer)
        try:
            if hops == 1:
                exit_node = route[0]
                hop1, t1 = await self._establish_hop(
                    transport,
                    exit_node,
                    target_host,
                    target_port,
                    mode="exit",
                    send_receipts=send_receipts,
                )
                hop_channels.append(hop1)
                timings["escrow_ms"] += t1["escrow_ms"]
                timings["handshake_ms"] += t1["handshake_ms"]
            else:
                relay_node, exit_node = route[0], route[1]
                # 外层洋葱：Client <-> Relay（指向 Exit）
                hop1, t1 = await self._establish_hop(
                    transport,
                    relay_node,
                    exit_node.host,
                    exit_node.port,
                    mode="relay",
                    send_receipts=send_receipts,
                )
                hop_channels.append(hop1)
                timings["escrow_ms"] += t1["escrow_ms"]
                timings["handshake_ms"] += t1["handshake_ms"]

                # 内层洋葱：在 Hop-1 加密信道内，直接与 Exit 完成端到端 X25519 握手！
                hop2, t2 = await self._establish_hop(
                    hop1,
                    exit_node,
                    target_host,
                    target_port,
                    mode="exit",
                    send_receipts=send_receipts,
                )
                hop_channels.append(hop2)
                timings["escrow_ms"] += t2["escrow_ms"]
                timings["handshake_ms"] += t2["handshake_ms"]

            meta = {
                "hops": hops,
                "route": [n.node_id for n in route],
                "route_addresses": [n.address for n in route],
                "session_ids": [h.session_id for h in hop_channels],
                "ranked_candidates": ranked_info,
                "timings": {k: round(v, 3) for k, v in timings.items()},
            }
            self._emit({"type": "TUNNEL_ESTABLISHED", **meta, "timestamp": time.time()})
            return hop_channels[-1], hop_channels, meta
        except (Exception, asyncio.CancelledError):
            if hop_channels:
                await self.close_tunnel(hop_channels)
            else:
                await transport.close()
            raise

    async def close_tunnel(self, hop_channels: List[EncryptedHopChannel]) -> None:
        """从内到外依次发送最终微支付凭证、等待结算回执并关闭所有加密跳。"""
        for idx in range(len(hop_channels) - 1, -1, -1):
            # 只有最外层跳（idx == 0）负责关闭底层 TCP 连接，内层跳不提前关闭外层通道
            await hop_channels[idx].close(close_transport=(idx == 0))

    # ---------- 高层 HTTP 请求与自动故障切换（Auto-Failover） ----------

    async def http_request(
        self,
        target_host: str,
        target_port: int,
        path: str = "/",
        method: str = "GET",
        body: bytes = b"",
        hops: int = 1,
        preferred_route: Optional[List[NodeRecord]] = None,
        auto_failover: bool = True,
        send_receipts: bool = True,
    ) -> Dict[str, Any]:
        """
        通过 dVPN 加密隧道发送 HTTP 请求；当启用 auto_failover 且主节点宕机时，
        自动向区块链上报 QoS 故障、排除故障节点、重新选路并秒级恢复请求！
        """
        excluded: set[str] = set()
        failover_events: List[Dict[str, Any]] = []
        t_start = time.perf_counter()

        for attempt in range(3):
            active_route = preferred_route if (attempt == 0 and preferred_route) else None
            hop_channels: List[EncryptedHopChannel] = []
            try:
                inner, hop_channels, meta = await self.open_tunnel(
                    target_host,
                    target_port,
                    hops=hops,
                    preferred_route=active_route,
                    exclude_addresses=excluded,
                    send_receipts=send_receipts,
                )

                req_headers = (
                    f"{method} {path} HTTP/1.1\r\n"
                    f"Host: {target_host}:{target_port}\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("utf-8")

                t_xfer0 = time.perf_counter()
                await inner.write_bytes(req_headers + body)

                resp_buf = bytearray()
                while True:
                    chunk = await inner.read_chunk(timeout=15.0)
                    if not chunk:
                        break
                    resp_buf.extend(chunk)
                t_xfer_ms = (time.perf_counter() - t_xfer0) * 1000.0

                total_bytes = sum(h.total_bytes for h in hop_channels)
                await self.close_tunnel(hop_channels)
                if any(self.control_plane.escrows[h.session_id].status == "OPEN" for h in hop_channels):
                    raise QuorumError("Tunnel settlement incomplete")

                raw_resp = bytes(resp_buf)
                header_part, _, body_part = raw_resp.partition(b"\r\n\r\n")
                status_line = header_part.split(b"\r\n")[0].decode("utf-8", errors="replace")

                return {
                    "ok": True,
                    "status_line": status_line,
                    "body": body_part,
                    "body_bytes": len(body_part),
                    "tunnel_bytes": total_bytes,
                    "receipts_sent": sum(h.receipts_sent for h in hop_channels),
                    "transfer_ms": round(t_xfer_ms, 3),
                    "total_ms": round((time.perf_counter() - t_start) * 1000.0, 3),
                    "route": meta["route"],
                    "session_ids": meta["session_ids"],
                    "timings": meta["timings"],
                    "failover_events": failover_events,
                }
            except (Exception, asyncio.CancelledError) as exc:
                await self.close_tunnel(hop_channels)
                if isinstance(exc, (asyncio.CancelledError, QuorumError)) or not auto_failover or attempt == 2:
                    raise

                # 标记失败节点并向区块链上报 QoS 故障（触发信誉扣分与质押罚没）
                # 双跳时出口也可能断线。仅处罚本次路径上复测不可达的节点。
                failed_node = None
                for cand in active_route or [h.provider_record for h in hop_channels]:
                    if await self.probe_node_rtt(cand, timeout=0.4) is None:
                        failed_node = cand
                        break
                if failed_node:
                    excluded.add(failed_node.address)
                    try:
                        qos_res = self.control_plane.report_node_qos(
                            self.identity,
                            failed_node.address,
                            success=False,
                            reason=str(exc),
                        )
                    except Exception:
                        qos_res = {}
                    ev = {
                        "type": "AUTO_FAILOVER",
                        "failed_node": failed_node.node_id,
                        "reason": str(exc),
                        "qos_slash": qos_res.get("result", {}),
                        "timestamp": time.time(),
                    }
                    failover_events.append(ev)
                    self._emit(ev)

        raise RuntimeError("All failover attempts exhausted")

    # ---------- 本地 HTTP 代理网关（供浏览器 / curl 实际接入测试） ----------

    async def start_local_proxy(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self._proxy_server = await asyncio.start_server(self._handle_proxy_conn, host, port)
        self.proxy_port = self._proxy_server.sockets[0].getsockname()[1]
        return self.proxy_port

    async def stop_local_proxy(self) -> None:
        if self._proxy_server:
            self._proxy_server.close()
            await self._proxy_server.wait_closed()
            self._proxy_server = None

    async def _handle_proxy_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            lines = header_bytes.decode("utf-8", errors="replace").split("\r\n")
            method, url, _ = lines[0].split(" ", 2)
            parsed = urlparse(url)
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or 80
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

            res = await self.http_request(host, port, path=path, method=method, hops=self.default_hops)
            body = res["body"]
            resp = (
                f"{res['status_line']}\r\n"
                f"X-DVPN-Route: {' -> '.join(res['route'])}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8") + body
            writer.write(resp)
            await writer.drain()
        except Exception as exc:
            err = f"dVPN Proxy Error: {exc}".encode("utf-8")
            writer.write(
                f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(err)}\r\nConnection: close\r\n\r\n".encode(
                    "utf-8"
                )
                + err
            )
            await writer.drain()
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
