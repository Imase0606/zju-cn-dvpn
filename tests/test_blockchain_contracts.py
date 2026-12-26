"""单元测试：区块链账本完整性、节点质押注册、微支付托管与签名结算合约。"""

import pytest

from dvpn.blockchain.contracts import DVPNControlPlane
from dvpn.blockchain.models import BandwidthReceipt, Identity
from dvpn.blockchain.validators import QuorumError


def test_staking_sybil_resistance_and_discovery():
    cp = DVPNControlPlane()
    node_id = Identity(label="Provider-1")
    cp.chain.mint(node_id.address, 200.0)

    # 低于最低质押门限（50 Token）应拒绝注册（防女巫攻击）
    with pytest.raises(ValueError, match="Sybil-resistance"):
        cp.register_node(node_id, "Node-Bad", "127.0.0.1", 9001, stake=10.0)

    # 正常质押注册成功
    res = cp.register_node(node_id, "Node-Good", "127.0.0.1", 9001, stake=100.0, price_per_mb=0.5)
    assert res["block_index"] == 1
    assert cp.chain.get_balance(node_id.address) == 100.0
    assert cp.chain.verify_chain() is True

    nodes = cp.discover_nodes()
    assert len(nodes) == 1
    assert nodes[0].node_id == "Node-Good"


def test_offchain_micropayment_receipt_settlement_and_forgery_rejection():
    cp = DVPNControlPlane()
    provider = Identity(label="Provider-A")
    client = Identity(label="Client-A")
    attacker = Identity(label="Attacker")

    cp.chain.mint(provider.address, 150.0)
    cp.chain.mint(client.address, 100.0)
    cp.register_node(provider, "Node-A", "127.0.0.1", 9100, stake=100.0, price_per_mb=1.0)

    # 客户端锁定 10 Token 押金
    esc = cp.open_session_escrow(client, provider.address, deposit=10.0)
    sid = esc["session_id"]
    assert cp.chain.get_balance(client.address) == 90.0

    # 伪造签名凭证必须被智能合约拒绝
    forged = BandwidthReceipt(
        session_id=sid,
        client_addr=client.address,
        provider_addr=provider.address,
        total_bytes=2 * 1024 * 1024,
        amount_due=2.0,
        nonce=1,
        signature="00" * 64,
    )
    with pytest.raises(ValueError, match="Invalid client Ed25519 signature"):
        cp.settle_session(provider, forged)

    # 正常客户端签发 2 MB 流量凭证（应付 2.0 Token，退还 8.0 Token）
    valid_rcpt = BandwidthReceipt(
        session_id=sid,
        client_addr=client.address,
        provider_addr=provider.address,
        total_bytes=2 * 1024 * 1024,
        amount_due=2.0,
        nonce=5,
    ).sign_with(client)

    # 非指定服务节点无法冒领结算
    with pytest.raises(ValueError, match="designated provider"):
        cp.settle_session(attacker, valid_rcpt)

    settle_res = cp.settle_session(provider, valid_rcpt)
    assert settle_res["result"]["payout"] == 2.0
    assert settle_res["result"]["refund"] == 8.0
    assert cp.chain.get_balance(provider.address) == 52.0  # 150 - 100 stake + 2 payout
    assert cp.chain.get_balance(client.address) == 98.0  # 100 - 10 + 8 refund
    assert cp.chain.verify_chain() is True
    with pytest.raises(ValueError, match="not open"):
        cp.refund_session(client, sid)


def test_refund_requires_authority_and_cannot_be_replayed():
    cp = DVPNControlPlane()
    provider, client = Identity(), Identity()
    cp.chain.mint(provider.address, 100)
    cp.chain.mint(client.address, 10)
    cp.register_node(provider, "Node-A", "127.0.0.1", 9100)
    sid = cp.open_session_escrow(client, provider.address)["session_id"]
    with pytest.raises(ValueError, match="Unauthorized"):
        cp.refund_session(Identity(), sid)
    cp.escrows[sid].accepted = True
    with pytest.raises(ValueError, match="Unauthorized"):
        cp.refund_session(client, sid)
    cp.refund_session(provider, sid)
    with pytest.raises(ValueError, match="not open"):
        cp.refund_session(provider, sid)
    assert cp.chain.get_balance(client.address) == 10
    assert cp.chain.blocks[-1].transactions[0]["tx_type"] == "REFUND_SESSION"


def test_validator_quorum_catchup_and_audit():
    cp = DVPNControlPlane()
    chain = cp.chain
    provider, client = Identity(), Identity()
    chain.mint(provider.address, 100)
    chain.mint(client.address, 10)
    chain.start_validators()
    validators = chain.validators
    try:
        with pytest.raises(ValueError, match="Sybil-resistance"):
            cp.register_node(provider, "Node-A", "127.0.0.1", 9100, stake=1)
        cp.register_node(provider, "Node-A", "127.0.0.1", 9100)
        assert len(chain.blocks[-1].approvals) == 3
        validators.stop(0)
        sid = cp.open_session_escrow(client, provider.address)["session_id"]
        assert len(chain.blocks[-1].approvals) == 2
        validators.stop(1)
        with pytest.raises(QuorumError):
            cp.refund_session(client, sid)
        assert chain.get_balance(client.address) == 0
        assert cp.escrows[sid].status == "OPEN"
        assert chain.next_nonce(client.address) == 2
        assert len(chain.blocks) == 3
        validators.start(0)
        cp.refund_session(client, sid)
        validators.start(1)
        assert validators.tips == {i: (3, chain.blocks[-1].block_hash) for i in range(3)}
        assert chain.get_balance(client.address) == 10
        assert chain.verify_chain()
        chain.blocks[-1].approvals.popitem()
        assert not chain.verify_chain()
    finally:
        chain.close()


def test_chain_audit_checks_transaction_payload():
    cp = DVPNControlPlane()
    provider = Identity()
    cp.chain.mint(provider.address, 100)
    cp.register_node(provider, "Node-A", "127.0.0.1", 9100)
    cp.chain.blocks[-1].transactions[0]["payload"]["stake"] = 200
    assert not cp.chain.verify_chain()
