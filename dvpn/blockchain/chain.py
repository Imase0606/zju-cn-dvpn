"""
轻量级区块链账本引擎（PoA 验证者出块 + Merkle Root + 链完整性校验）。
专为去中心化 VPN 控制平面设计，支持高并发线程安全读写、账本事件监听及链完整性审计。
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .models import Block, Identity, Transaction, compute_merkle_root
from .validators import Validators, valid_block


class Blockchain:
    """去中心化 VPN 区块链账本。"""

    def __init__(self, validator_identity: Optional[Identity] = None):
        self.validator = validator_identity or Identity(label="Validator-0")
        self._lock = threading.RLock()
        self.blocks: List[Block] = []
        self.balances: Dict[str, float] = {}
        self.nonces: Dict[str, int] = {}
        self._listeners: List[Callable[[Dict[str, Any]], None]] = []

        # 创建创世区块
        genesis = Block(
            index=0,
            prev_hash="0" * 64,
            transactions=[],
            validator=self.validator.address,
            timestamp=time.time(),
        )
        self.blocks.append(genesis)
        self._genesis_hash = genesis.block_hash
        self.validators: Optional[Validators] = None

    def start_validators(self) -> None:
        if len(self.blocks) != 1 or self.validators is not None:
            raise RuntimeError("Start validators before the first transaction")
        self.validators = Validators(self.blocks)

    def close(self) -> None:
        if self.validators:
            self.validators.close()

    def add_listener(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    def _emit(self, event: Dict[str, Any]) -> None:
        for cb in list(self._listeners):
            try:
                cb(event)
            except Exception:
                pass

    def mint(self, address: str, amount: float) -> float:
        """测试网水龙头：为账户注入初始实验 Token。"""
        if amount < 0:
            raise ValueError("Mint amount must be non-negative")
        with self._lock:
            self.balances[address] = round(self.balances.get(address, 0.0) + amount, 8)
            return self.balances[address]

    def get_balance(self, address: str) -> float:
        with self._lock:
            return round(self.balances.get(address, 0.0), 8)

    def next_nonce(self, address: str) -> int:
        with self._lock:
            return self.nonces.get(address, 0) + 1

    def commit_transaction(
        self,
        tx: Transaction,
        state_transition: Callable[[], Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        验证交易签名与 Nonce，执行原子状态转换并打包出块。
        """
        with self._lock:
            if not tx.verify_signature():
                raise ValueError("Invalid Ed25519 transaction signature")

            expected_nonce = self.nonces.get(tx.sender, 0) + 1
            if tx.nonce != expected_nonce:
                raise ValueError(f"Invalid nonce: expected {expected_nonce}, got {tx.nonce}")

            prev = self.blocks[-1]
            block = Block(
                index=prev.index + 1,
                prev_hash=prev.block_hash,
                transactions=[tx.to_dict()],
                validator=self.validator.address,
            )
            # 先取得验块签名，再执行合约。验证者只有收到已提交的区块后才推进高度。
            if self.validators:
                self.validators.approve(block)
            result = state_transition()
            self.nonces[tx.sender] = tx.nonce
            self.blocks.append(block)
            if self.validators:
                self.validators.publish(block)

            event = {
                "type": "BLOCK_MINED",
                "block_index": block.index,
                "block_hash": block.block_hash,
                "tx_type": tx.tx_type,
                "tx_hash": tx.tx_hash,
                "sender": tx.sender,
                "timestamp": block.timestamp,
                "result": result,
            }
            self._emit(event)
            return {
                "block_index": block.index,
                "block_hash": block.block_hash,
                "tx_hash": tx.tx_hash,
                "result": result,
            }

    def verify_chain(self) -> bool:
        """全链完整性校验：检查创世块、前驱哈希链接、Merkle 根和区块哈希。"""
        with self._lock:
            if not self.blocks:
                return False
            genesis = self.blocks[0]
            if (
                genesis.transactions or genesis.merkle_root != compute_merkle_root([])
                or genesis.block_hash != self._genesis_hash or genesis.compute_hash() != self._genesis_hash
            ):
                return False
            keys = set(self.validators.keys) if self.validators else set()
            nonces = {}
            for prev, blk in zip(self.blocks, self.blocks[1:]):
                if not valid_block(blk, prev, nonces, keys):
                    return False
                tx = blk.transactions[0]
                nonces[tx["sender"]] = tx["nonce"]
            return True

    def get_recent_blocks(self, limit: int = 15) -> List[Dict[str, Any]]:
        with self._lock:
            return [b.to_dict() for b in self.blocks[-limit:]][::-1]

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            total_txs = sum(len(b.transactions) for b in self.blocks)
            return {
                "height": len(self.blocks) - 1,
                "total_blocks": len(self.blocks),
                "total_transactions": total_txs,
                "chain_valid": self.verify_chain(),
                "validator_heights": {
                    i: tip[0] for i, tip in self.validators.tips.items()
                } if self.validators else {},
                "latest_hash": self.blocks[-1].block_hash,
            }
