"""单元测试：密码学握手（X25519 + HKDF + AES-256-GCM）与二进制线协议。"""

import hashlib
import pytest

from dvpn.net.crypto import EphemeralX25519, TunnelCipher, derive_session_keys
from dvpn.net.protocol import Frame, FrameType


def test_x25519_ecdh_and_aes_gcm_bidirectional():
    client_eph = EphemeralX25519()
    server_eph = EphemeralX25519()

    s1 = client_eph.exchange(server_eph.public_hex)
    s2 = server_eph.exchange(client_eph.public_hex)
    assert s1 == s2

    thash = hashlib.sha256(b"handshake-transcript").digest()
    c2s, s2c = derive_session_keys(s1, session_id=1001, transcript_hash=thash)
    assert c2s != s2c

    client_cipher = TunnelCipher(send_key=c2s, recv_key=s2c, session_id=1001)
    server_cipher = TunnelCipher(send_key=s2c, recv_key=c2s, session_id=1001)

    seq, ct = client_cipher.encrypt(b"Secret ZJU dVPN Message")
    assert b"Secret" not in ct
    pt = server_cipher.decrypt(seq, ct)
    assert pt == b"Secret ZJU dVPN Message"

    # 重放攻击拦截测试
    with pytest.raises(ValueError, match="Replay"):
        server_cipher.decrypt(seq, ct)

    # 密文篡改检测测试（AEAD Tag 校验）
    seq2, ct2 = client_cipher.encrypt(b"Another packet")
    tampered = bytearray(ct2)
    tampered[-1] ^= 0xFF
    with pytest.raises(Exception):
        server_cipher.decrypt(seq2, bytes(tampered))


def test_frame_encode_and_json_roundtrip():
    f = Frame.from_json(FrameType.PING, session_id=42, data={"hello": "dvpn"}, seq_num=7)
    raw = f.encode()
    assert raw[:4] == b"DVPN"
    assert f.payload_json()["hello"] == "dvpn"
