"""
dVPN 去中心化服务/中继节点（Provider / Relay Node）：
1. 启动时质押 Token 并向区块链控制平面注册 Ed25519 公钥、服务地址、带宽与单价
2. 响应客户端 PING 探测（支持模拟网络延迟，用于 QoS 智能路由评估）
3. 执行 1-RTT 双向认证握手（Ed25519 验签 + X25519 ECDH 前向安全密钥协商 + 链上押金验证）
4. 支持单跳出口转发（exit）与多跳洋葱中继转发（relay）
5. 实时流量计量 + 链下微支付凭证（BandwidthReceipt）验签 + 欠费熔断防白嫖 + 会话结束自动上链结算
6. 支持故障注入（simulate_crash / recover）用于验证与演示自动故障切换（Failover）
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Callable, Dict, Optional, Set

from dvpn.blockchain.contracts import DVPNControlPlane
from dvpn.blockchain.models import BandwidthReceipt, Identity, canonical_json, verify_ed25519_signature
from dvpn.net.crypto import EphemeralX25519, TunnelCipher, derive_session_keys
from dvpn.net.protocol import (
    Frame,
    FrameType,
    TCPByteChannel,
    read_frame,
    write_frame,
)

FLAG_TARGET_EOF = 0x0001


class DVPNNode:
    """去中心化 VPN 节点服务端（可同时担任 Relay 中继节点与 Exit 出口节点）。"""

    def __init__(
        self,
        node_id: str,
        control_plane: DVPNControlPlane,
        host: str = "127.0.0.1",
        port: int = 0,
        region: str = "CN-ZJ-Lab",
        role: str = "both",
        price_per_mb: float = 0.5,
        bandwidth_mbps: float = 100.0,
        stake: float = 100.0,
        artificial_latency_ms: float = 0.0,
        enforce_payment: bool = True,
        grace_window_bytes: int = 128 * 1024,
        inspector_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.node_id = node_id
        self.identity = Identity(label=node_id)
        self.control_plane = control_plane
        self.host = host
        self.port = port
        self.region = region
        self.role = role
        self.price_per_mb = price_per_mb
        self.bandwidth_mbps = bandwidth_mbps
        self.stake = stake
        self.artificial_latency_ms = artificial_latency_ms
        self.enforce_payment = enforce_payment
        self.grace_window_bytes = grace_window_bytes
        self.inspector_callback = inspector_callback

        self._server: Optional[asyncio.AbstractServer] = None
        self._active_writers: Set[asyncio.StreamWriter] = set()
        self.crashed: bool = False
        self.total_bytes_forwarded: int = 0
        self.active_connections: int = 0
        self.blocked_freeloaders: int = 0
        self.settled_sessions: int = 0

    def _emit_inspector(self, event: Dict[str, Any]) -> None:
        if self.inspector_callback:
            try:
                self.inspector_callback(event)
            except Exception:
                pass

    async def start(self, initial_mint: float = 200.0) -> int:
        """启动节点监听，铸造实验 Token 并向区块链控制平面质押注册。"""
        self._server = await asyncio.start_server(self._handle_connection, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]

        self.control_plane.chain.mint(self.identity.address, initial_mint)
        self.control_plane.register_node(
            node_identity=self.identity,
            node_id=self.node_id,
            host=self.host,
            port=self.port,
            region=self.region,
            role=self.role,
            price_per_mb=self.price_per_mb,
            bandwidth_mbps=self.bandwidth_mbps,
            stake=self.stake,
        )
        return self.port

    async def stop(self) -> None:
        """优雅关闭节点。"""
        for w in list(self._active_writers):
            try:
                w.close()
            except Exception:
                pass
        self._active_writers.clear()
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def simulate_crash(self) -> None:
        """故障注入：模拟节点突发性宕机（不更新链上状态，强制断开现有连接并拒绝新连接）。"""
        self.crashed = True
        for w in list(self._active_writers):
            try:
                w.close()
            except Exception:
                pass
        self._active_writers.clear()
        self._emit_inspector(
            {
                "type": "NODE_CRASHED",
                "node_id": self.node_id,
                "timestamp": time.time(),
            }
        )

    async def recover(self) -> None:
        """从模拟宕机中恢复节点在线状态。"""
        self.crashed = False
        rec = self.control_plane.get_node_by_address(self.identity.address)
        if rec and not rec.active:
            self.control_plane.set_node_active(self.identity, True)
        self._emit_inspector(
            {
                "type": "NODE_RECOVERED",
                "node_id": self.node_id,
                "timestamp": time.time(),
            }
        )

    async def _maybe_delay(self) -> None:
        if self.artificial_latency_ms > 0:
            await asyncio.sleep(self.artificial_latency_ms / 1000.0)

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self.crashed:
            writer.close()
            return

        self._active_writers.add(writer)
        self.active_connections += 1
        channel = TCPByteChannel(reader, writer)
        write_lock = asyncio.Lock()

        session_id = 0
        accepted = False
        latest_receipt: Optional[BandwidthReceipt] = None
        target_writer: Optional[asyncio.StreamWriter] = None

        try:
            first_frame = await asyncio.wait_for(read_frame(channel), timeout=10.0)

            # 1. 快速 RTT 探测（无需开会话）
            if first_frame.frame_type == FrameType.PING:
                await self._maybe_delay()
                if self.crashed:
                    return
                pong = Frame.from_json(
                    FrameType.PONG,
                    session_id=0,
                    data={
                        "node_id": self.node_id,
                        "address": self.identity.address,
                        "region": self.region,
                        "ts": time.time(),
                    },
                )
                await write_frame(channel, pong)
                return

            if first_frame.frame_type != FrameType.HANDSHAKE_INIT:
                await write_frame(
                    channel,
                    Frame.from_json(
                        FrameType.ERROR, 0, {"error": "Expected HANDSHAKE_INIT"}
                    ),
                )
                return

            # 2. 解析并验证 HANDSHAKE_INIT
            init_data = first_frame.payload_json()
            session_id = int(init_data["session_id"])
            client_addr = str(init_data["client_addr"])
            client_pubkey = str(init_data["client_pubkey"])
            client_eph_pub = str(init_data["eph_pub"])
            init_ts = float(init_data["timestamp"])
            client_sig = str(init_data["signature"])

            init_unsigned = canonical_json(
                {
                    "session_id": session_id,
                    "client_addr": client_addr,
                    "client_pubkey": client_pubkey,
                    "eph_pub": client_eph_pub,
                    "provider_addr": self.identity.address,
                    "timestamp": round(init_ts, 6),
                }
            )
            if not verify_ed25519_signature(client_pubkey, init_unsigned, client_sig):
                await write_frame(
                    channel,
                    Frame.from_json(
                        FrameType.ERROR,
                        session_id,
                        {"error": "Invalid client Ed25519 handshake signature"},
                    ),
                )
                return

            # 3. 验证链上会话押金（Escrow）有效性
            escrow = self.control_plane.escrows.get(session_id)
            if (
                not escrow
                or escrow.status != "OPEN"
                or escrow.accepted
                or escrow.provider_addr != self.identity.address
                or escrow.client_addr != client_addr
                or escrow.client_pubkey != client_pubkey
            ):
                await write_frame(
                    channel,
                    Frame.from_json(
                        FrameType.ERROR,
                        session_id,
                        {"error": "Missing or invalid on-chain SessionEscrow"},
                    ),
                )
                return

            escrow.accepted = accepted = True

            # 4. 生成临时 X25519 密钥对，派生前向安全双向 AES-256-GCM 密钥
            server_eph = EphemeralX25519()
            shared_secret = server_eph.exchange(client_eph_pub)

            resp_unsigned = canonical_json(
                {
                    "session_id": session_id,
                    "provider_addr": self.identity.address,
                    "provider_pubkey": self.identity.public_hex,
                    "eph_pub": server_eph.public_hex,
                    "client_eph_pub": client_eph_pub,
                }
            )
            server_sig = self.identity.sign_hex(resp_unsigned)
            transcript_hash = hashlib.sha256(init_unsigned + resp_unsigned).digest()
            c2s_key, s2c_key = derive_session_keys(shared_secret, session_id, transcript_hash)
            # 服务端发送用 s2c_key，接收用 c2s_key
            cipher = TunnelCipher(send_key=s2c_key, recv_key=c2s_key, session_id=session_id)

            await self._maybe_delay()
            resp_frame = Frame.from_json(
                FrameType.HANDSHAKE_RESP,
                session_id=session_id,
                data={
                    "session_id": session_id,
                    "node_id": self.node_id,
                    "provider_addr": self.identity.address,
                    "provider_pubkey": self.identity.public_hex,
                    "eph_pub": server_eph.public_hex,
                    "signature": server_sig,
                },
            )
            await write_frame(channel, resp_frame)

            # 5. 读取加密后的首个控制指令：CONNECT(host, port, mode)
            cmd_frame = await asyncio.wait_for(read_frame(channel), timeout=10.0)
            if cmd_frame.frame_type != FrameType.DATA:
                return
            cmd_plain = cipher.decrypt(cmd_frame.seq_num, cmd_frame.payload, int(FrameType.DATA))
            cmd_obj = json.loads(cmd_plain.decode("utf-8"))
            if cmd_obj.get("cmd") != "CONNECT":
                return

            target_host = str(cmd_obj["host"])
            target_port = int(cmd_obj["port"])
            tunnel_mode = str(cmd_obj.get("mode", "exit"))

            # 连接目标（出口模式连 Target Server；中继模式连下一跳 Exit Node）
            target_reader, target_writer = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port), timeout=5.0
            )
            ok_plain = json.dumps(
                {"status": "CONNECTED", "node_id": self.node_id, "mode": tunnel_mode}
            ).encode("utf-8")
            seq, ct = cipher.encrypt(ok_plain, int(FrameType.DATA))
            await write_frame(
                channel, Frame(FrameType.DATA, session_id, seq, ct)
            )

            # 6. 双向加密隧道转发 + 实时微支付流量计量（带信用反压机制）
            session_bytes = 0
            paid_bytes = 0
            highest_nonce = 0
            stop_event = asyncio.Event()
            payment_event = asyncio.Event()

            async def check_payment_allowance(allow_wait: bool = True) -> bool:
                if not self.enforce_payment:
                    return True
                if session_bytes - paid_bytes <= self.grace_window_bytes:
                    return True

                # 仅下行转发协程执行反压等待；上行读帧协程负责读取 RECEIPT，绝不自阻塞
                if allow_wait:
                    deadline = time.perf_counter() + 0.35
                    while (
                        session_bytes - paid_bytes > self.grace_window_bytes
                        and not stop_event.is_set()
                        and not self.crashed
                    ):
                        rem = deadline - time.perf_counter()
                        if rem <= 0:
                            break
                        payment_event.clear()
                        try:
                            await asyncio.wait_for(payment_event.wait(), timeout=rem)
                        except asyncio.TimeoutError:
                            break
                else:
                    # 上行突发允许 2x 宽限缓冲（等待客户端随后到达的 RECEIPT 帧）
                    if session_bytes - paid_bytes <= self.grace_window_bytes * 2:
                        return True

                unpaid = session_bytes - paid_bytes
                if unpaid > self.grace_window_bytes:
                    self.blocked_freeloaders += 1
                    self._emit_inspector(
                        {
                            "type": "PAYMENT_BLOCKED",
                            "node_id": self.node_id,
                            "session_id": session_id,
                            "session_bytes": session_bytes,
                            "paid_bytes": paid_bytes,
                            "timestamp": time.time(),
                        }
                    )
                    async with write_lock:
                        await write_frame(
                            channel,
                            Frame.from_json(
                                FrameType.ERROR,
                                session_id,
                                {
                                    "error": "PAYMENT_REQUIRED",
                                    "detail": f"Unpaid bandwidth {unpaid}B exceeded grace window {self.grace_window_bytes}B",
                                },
                            ),
                        )
                    stop_event.set()
                    return False
                return True

            async def pump_client_to_target() -> None:
                nonlocal session_bytes, paid_bytes, highest_nonce, latest_receipt
                while not stop_event.is_set() and not self.crashed:
                    try:
                        frame = await asyncio.wait_for(read_frame(channel), timeout=30.0)
                    except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError):
                        break

                    if frame.frame_type == FrameType.DATA:
                        if frame.flags & FLAG_TARGET_EOF:
                            if target_writer:
                                try:
                                    if target_writer.can_write_eof():
                                        target_writer.write_eof()
                                except Exception:
                                    pass
                            continue

                        plain = cipher.decrypt(frame.seq_num, frame.payload, int(FrameType.DATA))
                        session_bytes += len(plain)
                        self.total_bytes_forwarded += len(plain)

                        self._emit_inspector(
                            {
                                "type": "PACKET_INSPECT",
                                "node_id": self.node_id,
                                "mode": tunnel_mode,
                                "direction": "Client -> Node",
                                "session_id": session_id,
                                "seq": frame.seq_num,
                                "bytes": len(plain),
                                "ciphertext_hex": frame.payload[:48].hex(),
                                "plaintext_preview": (
                                    "[Double-Encrypted Onion Inner Layer]"
                                    if tunnel_mode == "relay"
                                    else plain[:120].decode("utf-8", errors="replace")
                                ),
                                "timestamp": time.time(),
                            }
                        )

                        if not await check_payment_allowance(allow_wait=False):
                            break
                        if self.artificial_latency_ms > 0:
                            await asyncio.sleep(self.artificial_latency_ms / 2000.0)

                        assert target_writer is not None
                        target_writer.write(plain)
                        await target_writer.drain()

                    elif frame.frame_type == FrameType.RECEIPT:
                        rcpt = BandwidthReceipt.from_dict(frame.payload_json())
                        if (
                            rcpt.session_id == session_id
                            and rcpt.provider_addr == self.identity.address
                            and rcpt.client_addr == escrow.client_addr
                            and rcpt.nonce > highest_nonce
                            and rcpt.total_bytes >= paid_bytes
                            and rcpt.verify_with_pubkey(escrow.client_pubkey)
                        ):
                            highest_nonce = rcpt.nonce
                            paid_bytes = rcpt.total_bytes
                            latest_receipt = rcpt
                            payment_event.set()
                            self._emit_inspector(
                                {
                                    "type": "RECEIPT_RECEIVED",
                                    "node_id": self.node_id,
                                    "session_id": session_id,
                                    "nonce": rcpt.nonce,
                                    "total_bytes": rcpt.total_bytes,
                                    "amount_due": rcpt.amount_due,
                                    "timestamp": time.time(),
                                }
                            )

                    elif frame.frame_type == FrameType.PING:
                        async with write_lock:
                            await write_frame(
                                channel,
                                Frame.from_json(
                                    FrameType.PONG,
                                    session_id,
                                    {"node_id": self.node_id, "ts": time.time()},
                                ),
                            )

                    elif frame.frame_type == FrameType.CLOSE:
                        stop_event.set()
                        break

                stop_event.set()

            async def pump_target_to_client() -> None:
                nonlocal session_bytes
                while not stop_event.is_set() and not self.crashed:
                    try:
                        chunk = await asyncio.wait_for(target_reader.read(32768), timeout=30.0)
                    except (asyncio.TimeoutError, ConnectionError):
                        break

                    if not chunk:
                        # 通知客户端目标端已 EOF，保持隧道打开以便客户端发来最终微支付凭证
                        async with write_lock:
                            seq, ct = cipher.encrypt(b"", int(FrameType.DATA))
                            await write_frame(
                                channel,
                                Frame(
                                    FrameType.DATA,
                                    session_id,
                                    seq,
                                    ct,
                                    flags=FLAG_TARGET_EOF,
                                ),
                            )
                        break

                    session_bytes += len(chunk)
                    self.total_bytes_forwarded += len(chunk)
                    if not await check_payment_allowance():
                        break

                    if self.artificial_latency_ms > 0:
                        await asyncio.sleep(self.artificial_latency_ms / 2000.0)

                    async with write_lock:
                        seq, ct = cipher.encrypt(chunk, int(FrameType.DATA))
                        await write_frame(
                            channel, Frame(FrameType.DATA, session_id, seq, ct)
                        )

                    self._emit_inspector(
                        {
                            "type": "PACKET_INSPECT",
                            "node_id": self.node_id,
                            "mode": tunnel_mode,
                            "direction": "Node -> Client",
                            "session_id": session_id,
                            "seq": seq,
                            "bytes": len(chunk),
                            "ciphertext_hex": ct[:48].hex(),
                            "plaintext_preview": (
                                "[Double-Encrypted Onion Inner Layer]"
                                if tunnel_mode == "relay"
                                else chunk[:120].decode("utf-8", errors="replace")
                            ),
                            "timestamp": time.time(),
                        }
                    )

            t1 = asyncio.create_task(pump_client_to_target())
            t2 = asyncio.create_task(pump_target_to_client())
            await asyncio.gather(t1, t2, return_exceptions=True)

        except Exception:
            pass
        finally:
            if target_writer:
                try:
                    target_writer.close()
                    await target_writer.wait_closed()
                except Exception:
                    pass

            # 仅清理本连接验证并接管的会话。模拟断线后仍可由本地节点完成清算。
            if accepted:
                try:
                    if latest_receipt is None:
                        self.control_plane.refund_session(self.identity, session_id)
                    else:
                        self.control_plane.settle_session(self.identity, latest_receipt)
                        self.settled_sessions += 1
                except (ValueError, RuntimeError) as exc:
                    self._emit_inspector({"type": "SETTLEMENT_FAILED", "session_id": session_id,
                                          "reason": str(exc), "timestamp": time.time()})
                    accepted = False
            # 向客户端回复 CLOSE-ACK，确保客户端在收到确认后再关闭外层洋葱通道
            if not self.crashed and accepted:
                try:
                    async with write_lock:
                        await write_frame(channel, Frame(FrameType.CLOSE, session_id, 0, b""))
                except Exception:
                    pass

            self._active_writers.discard(writer)
            self.active_connections = max(0, self.active_connections - 1)
            await channel.close()
