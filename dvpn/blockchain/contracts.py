"""
dVPN 区块链智能合约控制平面（Control Plane Smart Contracts）：
1. NodeRegistryContract: 节点质押注册、去中心化服务发现、恶意节点罚没（Slashing）
2. SessionEscrowContract: 会话押金托管（Escrow）+ 链下签名微支付流量凭证（BandwidthReceipt）验签结算
3. ReputationContract: 基于会话质量反馈的去中心化信誉评分机制
"""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, List, Optional

from .chain import Blockchain
from .models import (
    BandwidthReceipt,
    Identity,
    NodeRecord,
    SessionEscrow,
    Transaction,
)


class DVPNControlPlane:
    """集成节点注册、押金微支付与信誉评分三大合约的去中心化控制平面。"""

    MIN_PROVIDER_STAKE = 50.0  # 防女巫攻击（Sybil Resistance）最低质押门限
    MIN_SESSION_DEPOSIT = 1.0  # 会话最低预存押金

    def __init__(self, blockchain: Optional[Blockchain] = None):
        self.chain = blockchain or Blockchain()
        self._lock = threading.RLock()
        self.nodes: Dict[str, NodeRecord] = {}  # provider_addr -> NodeRecord
        self.escrows: Dict[int, SessionEscrow] = {}  # session_id -> SessionEscrow
        self._next_session_id = 1000

    # ---------- 辅助构造签名交易 ----------

    def _build_signed_tx(
        self, identity: Identity, tx_type: str, payload: Dict[str, Any]
    ) -> Transaction:
        tx = Transaction(
            tx_type=tx_type,
            sender=identity.address,
            sender_pubkey=identity.public_hex,
            payload=payload,
            nonce=self.chain.next_nonce(identity.address),
        )
        return tx.sign_with(identity)

    # ---------- 1. NodeRegistryContract：节点注册与去中心化发现 ----------

    def register_node(
        self,
        node_identity: Identity,
        node_id: str,
        host: str,
        port: int,
        region: str = "CN-ZJ-Lab",
        role: str = "both",
        price_per_mb: float = 0.5,
        bandwidth_mbps: float = 100.0,
        stake: float = 100.0,
    ) -> Dict[str, Any]:
        """服务节点质押 Token 并将公钥与 Endpoint 注册上链。"""
        payload = {
            "node_id": node_id,
            "host": host,
            "port": port,
            "region": region,
            "role": role,
            "price_per_mb": price_per_mb,
            "bandwidth_mbps": bandwidth_mbps,
            "stake": stake,
        }
        tx = self._build_signed_tx(node_identity, "REGISTER_NODE", payload)

        def apply_state() -> Dict[str, Any]:
            with self._lock:
                if stake < self.MIN_PROVIDER_STAKE:
                    raise ValueError(
                        f"Stake {stake} below minimum Sybil-resistance threshold {self.MIN_PROVIDER_STAKE}"
                    )
                if price_per_mb < 0:
                    raise ValueError("price_per_mb must be non-negative")
                bal = self.chain.get_balance(node_identity.address)
                existing = self.nodes.get(node_identity.address)
                extra_stake = stake - (existing.stake if existing else 0.0)
                if extra_stake > 0 and bal < extra_stake:
                    raise ValueError(
                        f"Insufficient balance for staking: have {bal}, need {extra_stake}"
                    )
                if extra_stake > 0:
                    self.chain.balances[node_identity.address] = round(bal - extra_stake, 8)

                record = NodeRecord(
                    node_id=node_id,
                    address=node_identity.address,
                    public_key=node_identity.public_hex,
                    host=host,
                    port=port,
                    region=region,
                    role=role,
                    price_per_mb=price_per_mb,
                    bandwidth_mbps=bandwidth_mbps,
                    stake=stake,
                    reputation=existing.reputation if existing else 85.0,
                    active=True,
                )
                self.nodes[node_identity.address] = record
                return {"node_id": node_id, "address": node_identity.address, "stake": stake}

        return self.chain.commit_transaction(tx, apply_state)

    def set_node_active(self, node_identity: Identity, active: bool) -> Dict[str, Any]:
        """节点自主上线/下线状态变更上链。"""
        tx = self._build_signed_tx(
            node_identity, "UPDATE_NODE_STATUS", {"active": active}
        )

        def apply_state() -> Dict[str, Any]:
            with self._lock:
                rec = self.nodes.get(node_identity.address)
                if not rec:
                    raise ValueError("Node not registered")
                rec.active = active
                rec.last_heartbeat = time.time()
                return {"node_id": rec.node_id, "active": active}

        return self.chain.commit_transaction(tx, apply_state)

    def discover_nodes(
        self,
        role: Optional[str] = None,
        min_reputation: float = 0.0,
        active_only: bool = True,
    ) -> List[NodeRecord]:
        """去中心化节点发现：客户端从区块链账本直接查询活跃服务节点。"""
        with self._lock:
            result: List[NodeRecord] = []
            for rec in self.nodes.values():
                if active_only and not rec.active:
                    continue
                if rec.reputation < min_reputation:
                    continue
                if role and rec.role not in (role, "both"):
                    continue
                result.append(rec)
            return sorted(result, key=lambda r: (-r.reputation, r.price_per_mb))

    def get_node_by_address(self, address: str) -> Optional[NodeRecord]:
        with self._lock:
            return self.nodes.get(address)

    # ---------- 2. SessionEscrowContract：押金锁定与链下微支付凭证结算 ----------

    def open_session_escrow(
        self,
        client_identity: Identity,
        provider_addr: str,
        deposit: float = 10.0,
    ) -> Dict[str, Any]:
        """客户端在建连前向智能合约锁定会话押金（Escrow）。"""
        with self._lock:
            self._next_session_id += 1
            session_id = self._next_session_id

        payload = {
            "session_id": session_id,
            "provider_addr": provider_addr,
            "deposit": deposit,
        }
        tx = self._build_signed_tx(client_identity, "OPEN_ESCROW", payload)

        def apply_state() -> Dict[str, Any]:
            with self._lock:
                provider = self.nodes.get(provider_addr)
                if not provider or not provider.active:
                    raise ValueError("Target provider node is not registered or inactive")
                if deposit < self.MIN_SESSION_DEPOSIT:
                    raise ValueError(f"Deposit {deposit} below minimum {self.MIN_SESSION_DEPOSIT}")
                bal = self.chain.get_balance(client_identity.address)
                if bal < deposit:
                    raise ValueError(f"Insufficient client balance: have {bal}, need {deposit}")

                self.chain.balances[client_identity.address] = round(bal - deposit, 8)
                escrow = SessionEscrow(
                    session_id=session_id,
                    client_addr=client_identity.address,
                    client_pubkey=client_identity.public_hex,
                    provider_addr=provider_addr,
                    deposit=deposit,
                    price_per_mb=provider.price_per_mb,
                )
                self.escrows[session_id] = escrow
                provider.total_sessions += 1
                return {
                    "session_id": session_id,
                    "provider_id": provider.node_id,
                    "deposit": deposit,
                    "price_per_mb": provider.price_per_mb,
                }

        res = self.chain.commit_transaction(tx, apply_state)
        res["session_id"] = session_id
        return res

    def refund_session(self, signer: Identity, session_id: int) -> Dict[str, Any]:
        """握手前由客户端撤销，握手通过后只有指定节点可放弃收款。"""
        tx = self._build_signed_tx(signer, "REFUND_SESSION", {"session_id": session_id})

        def apply_state() -> Dict[str, Any]:
            with self._lock:
                escrow = self.escrows.get(session_id)
                if not escrow or escrow.status != "OPEN":
                    raise ValueError("Escrow is not open")
                owner = escrow.provider_addr if escrow.accepted else escrow.client_addr
                if signer.address != owner:
                    raise ValueError("Unauthorized refund")
                addr = escrow.client_addr
                self.chain.balances[addr] = round(self.chain.get_balance(addr) + escrow.deposit, 8)
                escrow.status = "REFUNDED"
                escrow.settled_at = time.time()
                return {"session_id": session_id, "refund": escrow.deposit}

        return self.chain.commit_transaction(tx, apply_state)

    def settle_session(
        self,
        provider_identity: Identity,
        receipt: BandwidthReceipt,
    ) -> Dict[str, Any]:
        """
        服务节点提交客户端最后签发的最高额度链下微支付凭证（BandwidthReceipt），
        智能合约验证 Ed25519 签名后自动划转带宽费用并将剩余押金退还客户端。
        """
        payload = {"receipt": receipt.to_dict()}
        tx = self._build_signed_tx(provider_identity, "SETTLE_SESSION", payload)

        def apply_state() -> Dict[str, Any]:
            with self._lock:
                escrow = self.escrows.get(receipt.session_id)
                if not escrow:
                    raise ValueError(f"Escrow session {receipt.session_id} not found")
                if escrow.status != "OPEN":
                    raise ValueError(f"Escrow session {receipt.session_id} already {escrow.status}")
                if escrow.provider_addr != provider_identity.address:
                    raise ValueError("Only the designated provider can settle this escrow")
                if receipt.provider_addr != provider_identity.address:
                    raise ValueError("Receipt provider mismatch")
                if receipt.client_addr != escrow.client_addr:
                    raise ValueError("Receipt client mismatch")
                if not receipt.verify_with_pubkey(escrow.client_pubkey):
                    raise ValueError("Invalid client Ed25519 signature on BandwidthReceipt")
                if receipt.total_bytes < 0 or receipt.amount_due < 0:
                    raise ValueError("Negative usage in receipt")

                # 费用上限不超过锁定押金，防止超额扣款
                expected_cost = round((receipt.total_bytes / (1024 * 1024)) * escrow.price_per_mb, 8)
                payout = min(escrow.deposit, max(receipt.amount_due, expected_cost))
                payout = round(payout, 8)
                refund = round(escrow.deposit - payout, 8)

                # 资金结算
                self.chain.balances[provider_identity.address] = round(
                    self.chain.get_balance(provider_identity.address) + payout, 8
                )
                self.chain.balances[escrow.client_addr] = round(
                    self.chain.get_balance(escrow.client_addr) + refund, 8
                )

                escrow.status = "SETTLED"
                escrow.settled_bytes = receipt.total_bytes
                escrow.settled_amount = payout
                escrow.highest_nonce = receipt.nonce
                escrow.settled_at = time.time()

                # 正向更新节点信誉分与累计服务流量
                provider = self.nodes.get(provider_identity.address)
                if provider:
                    provider.successful_sessions += 1
                    provider.total_bytes_served += receipt.total_bytes
                    provider.reputation = round(min(100.0, provider.reputation + 0.8), 2)

                return {
                    "session_id": receipt.session_id,
                    "settled_bytes": receipt.total_bytes,
                    "payout": payout,
                    "refund": refund,
                }

        return self.chain.commit_transaction(tx, apply_state)

    # ---------- 3. ReputationContract：QoS 反馈与掉线惩罚 ----------

    def report_node_qos(
        self,
        reporter_identity: Identity,
        provider_addr: str,
        success: bool,
        measured_rtt_ms: float = 0.0,
        reason: str = "",
    ) -> Dict[str, Any]:
        """客户端向链上提交节点服务质量反馈，掉线/异常节点扣减信誉并触发罚没预警。"""
        payload = {
            "provider_addr": provider_addr,
            "success": success,
            "measured_rtt_ms": round(measured_rtt_ms, 2),
            "reason": reason,
        }
        tx = self._build_signed_tx(reporter_identity, "REPORT_QOS", payload)

        def apply_state() -> Dict[str, Any]:
            with self._lock:
                provider = self.nodes.get(provider_addr)
                if not provider:
                    raise ValueError("Provider not found")
                if success:
                    bonus = 1.0 if measured_rtt_ms < 50 else 0.5
                    provider.reputation = round(min(100.0, provider.reputation + bonus), 2)
                else:
                    provider.reputation = round(max(0.0, provider.reputation - 12.0), 2)
                    # 严重失信或宕机时扣罚部分质押金（Slashing）
                    slash = round(min(provider.stake, 5.0), 4)
                    provider.stake = round(provider.stake - slash, 4)
                    if provider.reputation < 30.0:
                        provider.active = False
                return {
                    "node_id": provider.node_id,
                    "new_reputation": provider.reputation,
                    "remaining_stake": provider.stake,
                    "active": provider.active,
                }

        return self.chain.commit_transaction(tx, apply_state)

    def get_snapshot(self) -> Dict[str, Any]:
        """导出控制平面完整快照供 Web 大屏展示。"""
        with self._lock:
            return {
                "chain_stats": self.chain.get_stats(),
                "nodes": [n.to_dict() for n in self.nodes.values()],
                "escrows": [e.to_dict() for e in list(self.escrows.values())[-20:]][::-1],
                "recent_blocks": self.chain.get_recent_blocks(12),
                "balances": dict(self.chain.balances),
            }
