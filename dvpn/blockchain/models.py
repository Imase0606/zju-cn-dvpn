"""
区块链数据模型定义：
- Identity: 基于 Ed25519 的去中心化身份（DID/钱包地址）
- Transaction: 签名交易数据结构
- Block: 链式哈希区块结构（含 Merkle 根）
- NodeRecord: 链上注册的 dVPN 服务/中继节点元数据
- SessionEscrow: 链上押金托管会话状态
- BandwidthReceipt: 链下微支付签名流量凭证（状态通道支票）
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization


def canonical_json(data: Any) -> bytes:
    """确定性 JSON 序列化，确保跨节点哈希和签名一致。"""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def derive_address(pub_bytes: bytes) -> str:
    """从 Ed25519 公钥派生 20 字节去中心化地址（0x 前缀）。"""
    return "0x" + hashlib.sha256(pub_bytes).hexdigest()[:40]


def verify_ed25519_signature(pub_hex: str, message: bytes, sig_hex: str) -> bool:
    """验证 Ed25519 签名是否有效。"""
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(sig_hex), message)
        return True
    except Exception:
        return False


class Identity:
    """去中心化身份（基于 Ed25519 公私钥对，兼作链上钱包与隧道身份凭证）。"""

    def __init__(self, private_key: Optional[Ed25519PrivateKey] = None, label: str = ""):
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self.public_bytes: bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_hex: str = self.public_bytes.hex()
        self.address: str = derive_address(self.public_bytes)
        self.label: str = label or self.address[:10]

    def sign(self, message: bytes) -> bytes:
        return self._private_key.sign(message)

    def sign_hex(self, message: bytes) -> str:
        return self.sign(message).hex()

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self._public_key.verify(signature, message)
            return True
        except Exception:
            return False

    def to_public_dict(self) -> Dict[str, str]:
        return {
            "label": self.label,
            "address": self.address,
            "public_key": self.public_hex,
        }


@dataclass
class Transaction:
    """链上交易对象，包含发送者公钥与 Ed25519 签名。"""

    tx_type: str  # REGISTER_NODE, DEREGISTER_NODE, OPEN_ESCROW, SETTLE_SESSION, REPORT_QOS, TRANSFER
    sender: str
    sender_pubkey: str
    payload: Dict[str, Any]
    nonce: int
    timestamp: float = field(default_factory=time.time)
    signature: str = ""
    tx_hash: str = ""

    def signing_payload(self) -> bytes:
        return canonical_json(
            {
                "tx_type": self.tx_type,
                "sender": self.sender,
                "sender_pubkey": self.sender_pubkey,
                "payload": self.payload,
                "nonce": self.nonce,
                "timestamp": round(self.timestamp, 6),
            }
        )

    def sign_with(self, identity: Identity) -> "Transaction":
        if identity.address != self.sender:
            raise ValueError("Identity address does not match transaction sender")
        self.sender_pubkey = identity.public_hex
        raw = self.signing_payload()
        self.signature = identity.sign_hex(raw)
        self.tx_hash = sha256_hex(raw + bytes.fromhex(self.signature))
        return self

    def verify_signature(self) -> bool:
        if not self.signature or not self.sender_pubkey:
            return False
        if derive_address(bytes.fromhex(self.sender_pubkey)) != self.sender:
            return False
        raw = self.signing_payload()
        if not verify_ed25519_signature(self.sender_pubkey, raw, self.signature):
            return False
        expected_hash = sha256_hex(raw + bytes.fromhex(self.signature))
        return self.tx_hash == expected_hash

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_merkle_root(tx_hashes: List[str]) -> str:
    """计算区块内所有交易哈希的 Merkle Tree 根哈希。"""
    if not tx_hashes:
        return sha256_hex(b"EMPTY_MERKLE_TREE")
    layer = list(tx_hashes)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        next_layer = []
        for i in range(0, len(layer), 2):
            combined = (layer[i] + layer[i + 1]).encode("utf-8")
            next_layer.append(sha256_hex(combined))
        layer = next_layer
    return layer[0]


@dataclass
class Block:
    """区块链区块结构（PoA 联盟/验证者出块 + Merkle Root）。"""

    index: int
    prev_hash: str
    transactions: List[Dict[str, Any]]
    validator: str
    timestamp: float = field(default_factory=time.time)
    merkle_root: str = ""
    block_hash: str = ""
    approvals: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        tx_hashes = [tx["tx_hash"] for tx in self.transactions]
        if not self.merkle_root:
            self.merkle_root = compute_merkle_root(tx_hashes)
        if not self.block_hash:
            self.block_hash = self.compute_hash()

    def compute_hash(self) -> str:
        header = canonical_json(
            {
                "index": self.index,
                "prev_hash": self.prev_hash,
                "merkle_root": self.merkle_root,
                "validator": self.validator,
                "timestamp": round(self.timestamp, 6),
                "tx_count": len(self.transactions),
            }
        )
        return sha256_hex(header)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NodeRecord:
    """链上注册的 dVPN 节点记录（替代中心化目录服务器）。"""

    node_id: str
    address: str
    public_key: str
    host: str
    port: int
    region: str
    role: str  # "exit", "relay", "both"
    price_per_mb: float  # Token / MB
    bandwidth_mbps: float
    stake: float
    reputation: float = 80.0  # [0, 100]
    active: bool = True
    registered_at: float = field(default_factory=time.time)
    last_heartbeat: float = field(default_factory=time.time)
    total_sessions: int = 0
    successful_sessions: int = 0
    total_bytes_served: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SessionEscrow:
    """链上会话押金托管状态（微支付状态通道锚点）。"""

    session_id: int
    client_addr: str
    client_pubkey: str
    provider_addr: str
    deposit: float
    price_per_mb: float
    created_at: float = field(default_factory=time.time)
    status: str = "OPEN"  # OPEN, SETTLED, REFUNDED
    accepted: bool = False  # 本地握手标记，节点接管后客户端不能单方撤销
    settled_bytes: int = 0
    settled_amount: float = 0.0
    highest_nonce: int = 0
    settled_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BandwidthReceipt:
    """
    链下微支付签名流量凭证（Off-chain State Channel Receipt）。
    客户端在隧道通信过程中每累计传输一定字节数，即向节点发送递增的签名凭证；
    会话结束时节点仅需提交最后一张最高 nonce 的凭证上链完成结算。
    """

    session_id: int
    client_addr: str
    provider_addr: str
    total_bytes: int
    amount_due: float
    nonce: int
    timestamp: float = field(default_factory=time.time)
    signature: str = ""

    def signing_payload(self) -> bytes:
        return canonical_json(
            {
                "session_id": self.session_id,
                "client_addr": self.client_addr,
                "provider_addr": self.provider_addr,
                "total_bytes": self.total_bytes,
                "amount_due": round(self.amount_due, 8),
                "nonce": self.nonce,
                "timestamp": round(self.timestamp, 6),
            }
        )

    def sign_with(self, client_identity: Identity) -> "BandwidthReceipt":
        if client_identity.address != self.client_addr:
            raise ValueError("Receipt signer address mismatch")
        self.signature = client_identity.sign_hex(self.signing_payload())
        return self

    def verify_with_pubkey(self, client_pubkey_hex: str) -> bool:
        if not self.signature:
            return False
        if derive_address(bytes.fromhex(client_pubkey_hex)) != self.client_addr:
            return False
        return verify_ed25519_signature(client_pubkey_hex, self.signing_payload(), self.signature)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BandwidthReceipt":
        return cls(
            session_id=int(data["session_id"]),
            client_addr=str(data["client_addr"]),
            provider_addr=str(data["provider_addr"]),
            total_bytes=int(data["total_bytes"]),
            amount_due=float(data["amount_due"]),
            nonce=int(data["nonce"]),
            timestamp=float(data["timestamp"]),
            signature=str(data.get("signature", "")),
        )
