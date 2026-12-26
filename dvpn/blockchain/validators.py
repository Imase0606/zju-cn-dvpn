"""本机许可账本。三个进程独立验块和保存副本，协调进程负责交易排序与合约执行。"""

from __future__ import annotations

import multiprocessing
import os
from multiprocessing.connection import Connection

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .models import Block, Identity, Transaction, compute_merkle_root, verify_ed25519_signature


class QuorumError(RuntimeError):
    """未取得足够的有效签名，交易未执行。"""


def valid_block(block: Block, prev: Block, nonces: dict, keys: set[str]) -> bool:
    """空 keys 用于未签署的候选块及单进程合约单测。"""
    if (
        block.index != prev.index + 1
        or block.prev_hash != prev.block_hash
        or block.validator != prev.validator
        or len(block.transactions) != 1
    ):
        return False
    try:
        tx = Transaction(**block.transactions[0])
        if not tx.verify_signature() or tx.nonce != nonces.get(tx.sender, 0) + 1:
            return False
        if block.merkle_root != compute_merkle_root([tx.tx_hash]):
            return False
        if block.block_hash != block.compute_hash():
            return False
        if keys:
            votes = sum(
                verify_ed25519_signature(key, block.block_hash.encode(), sig)
                for key, sig in block.approvals.items() if key in keys
            )
            return votes > len(keys) // 2
        return True
    except (TypeError, ValueError, KeyError):
        return False


def _replicate(pipe: Connection, seed: bytes, keys: set[str], genesis: Block) -> None:
    identity = Identity(Ed25519PrivateKey.from_private_bytes(seed))
    blocks = [genesis]
    nonces = {}
    try:
        while True:
            command, data = pipe.recv()
            if command == "vote":
                vote = None
                if valid_block(data, blocks[-1], nonces, set()):
                    vote = identity.sign_hex(data.block_hash.encode())
                pipe.send(vote)
            elif command == "sync":
                for block in data:
                    if not valid_block(block, blocks[-1], nonces, keys):
                        raise ValueError("Invalid certified block")
                    blocks.append(block)
                    tx = block.transactions[0]
                    nonces[tx["sender"]] = tx["nonce"]
                pipe.send((blocks[-1].index, blocks[-1].block_hash))
    except (EOFError, OSError):
        pass
    finally:
        pipe.close()


class Validators:
    """每次实验生成一组临时密钥，重启同一副本时保留其身份。"""

    def __init__(self, blocks: list[Block]):
        self.blocks = blocks
        self._seeds = [os.urandom(32) for _ in range(3)]
        self.keys = [Identity(Ed25519PrivateKey.from_private_bytes(s)).public_hex for s in self._seeds]
        self._workers = {}
        self.tips = {}
        try:
            for i in range(3):
                self.start(i)
        except Exception:
            self.close()
            raise

    def start(self, i: int) -> None:
        if i in self._workers:
            raise ValueError("Validator already running")
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe()
        proc = ctx.Process(target=_replicate, daemon=True,
                           args=(child, self._seeds[i], set(self.keys), self.blocks[0]))
        proc.start()
        child.close()
        self._workers[i] = (proc, parent)
        self._sync([i], self.blocks[1:], timeout=15)
        if i not in self.tips:
            raise RuntimeError("Validator failed to synchronize")

    def stop(self, i: int) -> None:
        proc, pipe = self._workers.pop(i)
        self.tips.pop(i, None)
        pipe.close()
        proc.join(timeout=1)
        if proc.is_alive():
            proc.terminate()
            proc.join()
        proc.close()

    def close(self) -> None:
        for i in list(self._workers):
            self.stop(i)

    def _exchange(self, indices, command, data, timeout=2):
        pending = {}
        for i in list(indices):
            _, pipe = self._workers[i]
            try:
                pipe.send((command, data))
                pending[i] = pipe
            except (EOFError, OSError):
                self.stop(i)
        for i, pipe in pending.items():
            try:
                if pipe.poll(timeout):
                    yield i, pipe.recv()
                    continue
            except (EOFError, OSError):
                pass
            self.stop(i)

    def approve(self, block: Block) -> None:
        for i, vote in self._exchange(self._workers, "vote", block):
            key = self.keys[i]
            if vote and verify_ed25519_signature(key, block.block_hash.encode(), vote):
                block.approvals[key] = vote
        if len(block.approvals) < 2:
            raise QuorumError("Need two of three validators")

    def _sync(self, indices, blocks, timeout=2) -> None:
        tip = self.blocks[-1]
        for i, reply in self._exchange(indices, "sync", blocks, timeout):
            if reply == (tip.index, tip.block_hash):
                self.tips[i] = reply
            else:
                self.stop(i)

    def publish(self, block: Block) -> None:
        self._sync(self._workers, [block])
