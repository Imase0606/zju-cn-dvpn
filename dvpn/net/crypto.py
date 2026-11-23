"""
dVPN 数据平面现代密码学引擎：
- X25519 (ECDH): 每次会话生成临时公私钥，提供前向安全性（Perfect Forward Secrecy）
- HKDF-SHA256: 从共享密钥与握手抄本哈希派生独立的双向对称密钥（c2s_key, s2c_key）
- AES-256-GCM: 认证加密（AEAD），结合 SessionID 与递增 SeqNum 作为 AAD 防止篡改与重放攻击
"""

from __future__ import annotations

import os
import struct
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class EphemeralX25519:
    """临时 X25519 密钥交换对象（每次隧道握手独立生成）。"""

    def __init__(self) -> None:
        self._priv = X25519PrivateKey.generate()
        self._pub = self._priv.public_key()
        self.public_bytes: bytes = self._pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.public_hex: str = self.public_bytes.hex()

    def exchange(self, peer_public_hex: str) -> bytes:
        peer_pub = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_public_hex))
        return self._priv.exchange(peer_pub)


def derive_session_keys(
    shared_secret: bytes,
    session_id: int,
    transcript_hash: bytes,
) -> Tuple[bytes, bytes]:
    """
    通过 HKDF-SHA256 派生双向独立的 256-bit 会话密钥：
    返回 (client_to_server_key, server_to_client_key)。
    """
    salt = struct.pack("!Q", session_id) + transcript_hash
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        info=b"dvpn-v1-aead-session-keys",
    )
    key_material = hkdf.derive(shared_secret)
    return key_material[:32], key_material[32:]


class TunnelCipher:
    """
    AES-256-GCM 双向隧道加密器。
    - 加密输出格式: 12B Nonce || Ciphertext || 16B GCM Auth Tag
    - AAD 绑定 (session_id, seq_num, frame_type)，防止帧类型伪造和重放攻击
    """

    def __init__(self, send_key: bytes, recv_key: bytes, session_id: int):
        self._send_aead = AESGCM(send_key)
        self._recv_aead = AESGCM(recv_key)
        self.session_id = session_id
        self._send_seq = 0
        self._last_recv_seq = 0

    def next_send_seq(self) -> int:
        self._send_seq += 1
        return self._send_seq

    def _build_aad(self, seq_num: int, frame_type: int) -> bytes:
        return struct.pack("!QIB", self.session_id, seq_num, frame_type)

    def encrypt(self, plaintext: bytes, frame_type: int = 0x03) -> Tuple[int, bytes]:
        """加密明文载荷，返回 (seq_num, nonce + ciphertext_and_tag)。"""
        seq = self.next_send_seq()
        nonce = os.urandom(12)
        aad = self._build_aad(seq, frame_type)
        ct = self._send_aead.encrypt(nonce, plaintext, aad)
        return seq, nonce + ct

    def decrypt(self, seq_num: int, payload: bytes, frame_type: int = 0x03) -> bytes:
        """
        校验严格递增序列号（防重放攻击）并解密校验 GCM 认证标签（防篡改）。
        """
        if seq_num <= self._last_recv_seq:
            raise ValueError(
                f"Replay or out-of-order frame detected: seq={seq_num} <= last={self._last_recv_seq}"
            )
        if len(payload) < 28:  # 12B nonce + 16B tag minimum
            raise ValueError("Encrypted payload too short")
        nonce = payload[:12]
        ct = payload[12:]
        aad = self._build_aad(seq_num, frame_type)
        plaintext = self._recv_aead.decrypt(nonce, ct, aad)
        self._last_recv_seq = seq_num
        return plaintext
