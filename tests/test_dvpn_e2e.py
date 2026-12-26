"""端到端集成测试：1-Hop 隧道、2-Hop 双层洋葱隧道、防白嫖欠费熔断、节点宕机自动故障切换、本地代理网关。"""

import asyncio
import json

import pytest

from dvpn.dashboard.cluster import DVPNCluster


def test_e2e_single_hop_and_two_hop_onion_and_settlement():
    async def run():
        cluster = DVPNCluster()
        await cluster.start(proxy_port=0)
        try:
            # 1. 测试 1-Hop 加密隧道传输与链上自动结算
            chain = cluster.control_plane.chain
            height = len(chain.blocks)
            r1 = await cluster.send_demo_request("SingleHopTest", hops=1)
            assert r1["ok"] is True
            assert len(r1["route"]) == 1
            assert r1["response"]["echo"] == "SingleHopTest"
            sid1 = r1["session_ids"][0]
            assert cluster.control_plane.escrows[sid1].status == "SETTLED"
            assert len(chain.blocks) == height + 2

            # 2. 测试 2-Hop 双层洋葱加密隧道（Relay + Exit）
            r2 = await cluster.send_demo_request("TwoHopOnionTest", hops=2)
            assert r2["ok"] is True
            assert len(r2["route"]) == 2
            assert r2["route"][0] != r2["route"][1]
            assert r2["response"]["echo"] == "TwoHopOnionTest"
            for sid in r2["session_ids"]:
                assert cluster.control_plane.escrows[sid].status == "SETTLED"
            assert len(chain.blocks) == height + 2 + 4
            tip = chain.blocks[-1]
            assert chain.validators.tips == {i: (tip.index, tip.block_hash) for i in range(3)}

            # 3. 测试大文件流（128 KB）1-Hop 与 2-Hop 洋葱多张链下微支付凭证
            r3 = await cluster.send_demo_request(hops=1, download_kb=128)
            assert r3["ok"] is True
            assert r3["tunnel_bytes"] >= 128 * 1024
            assert r3["receipts_sent"] >= 4

            r4 = await cluster.send_demo_request(hops=2, download_kb=128)
            assert r4["ok"] is True
            assert len(r4["route"]) == 2
            assert r4["tunnel_bytes"] >= 256 * 1024
            for sid in r4["session_ids"]:
                assert cluster.control_plane.escrows[sid].status == "SETTLED"

            assert cluster.control_plane.chain.verify_chain() is True
        finally:
            await cluster.stop()

    asyncio.run(run())


def test_e2e_anti_freeloader_payment_enforcement():
    async def run():
        cluster = DVPNCluster()
        await cluster.start(proxy_port=0)
        try:
            res = await cluster.demo_freeloader_attack()
            assert res["blocked"] is True
            assert "PAYMENT_REQUIRED" in res["reason"]
            cp = cluster.control_plane
            assert [e.status for e in cp.escrows.values()] == ["REFUNDED"]
            assert cp.chain.get_balance(cluster.client.identity.address) == 500.0
        finally:
            await cluster.stop()

    asyncio.run(run())


@pytest.mark.parametrize("hops", [1, 2])
def test_e2e_automatic_failover_and_reputation_slashing(hops):
    async def run():
        cluster = DVPNCluster()
        await cluster.start(proxy_port=0)
        try:
            res = await cluster.demo_failover(hops=hops)
            assert res["ok"] is True
            crashed_id = res["crashed_primary"]
            assert crashed_id not in res["recovered_route"]
            assert len(res["failover_events"]) >= 1
            assert res["response"]["echo"] == "Auto-Failover-Recovery-Success!"

            # 验证故障节点的链上信誉与质押金已被自动罚没
            crashed_node = cluster.nodes[crashed_id]
            rec = cluster.control_plane.get_node_by_address(crashed_node.identity.address)
            assert rec is not None
            assert rec.reputation < 85.0
            assert rec.stake < crashed_node.stake
            cp = cluster.control_plane
            escrows = list(cp.escrows.values())
            assert [e.status for e in escrows] == ["REFUNDED"] + ["SETTLED"] * hops
            assert cp.chain.get_balance(cluster.client.identity.address) == round(
                500.0 - sum(e.settled_amount for e in escrows), 8
            )
        finally:
            await cluster.stop()

    asyncio.run(run())


def test_e2e_exit_failure_refunds_inner_hop_and_preserves_relay_stake():
    async def run():
        cluster = DVPNCluster()
        await cluster.start(proxy_port=0)
        try:
            cp = cluster.control_plane
            relay, exit_node = cp.discover_nodes()[:2]
            stake = relay.stake
            await cluster.nodes[exit_node.node_id].simulate_crash()
            result = await cluster.client.http_request(
                cluster.target.host, cluster.target.port, path="/echo?msg=retry",
                hops=2, preferred_route=[relay, exit_node],
            )
            assert json.loads(result["body"])["echo"] == "retry"
            assert result["failover_events"][0]["failed_node"] == exit_node.node_id
            assert relay.stake == stake
            assert [e.status for e in cp.escrows.values()] == [
                "SETTLED", "REFUNDED", "SETTLED", "SETTLED"
            ]
        finally:
            await cluster.stop()

    asyncio.run(run())


def test_e2e_local_http_proxy():
    async def run():
        cluster = DVPNCluster()
        await cluster.start(proxy_port=0)
        try:
            assert cluster.client is not None
            reader, writer = await asyncio.open_connection("127.0.0.1", cluster.client.proxy_port)
            target_url = f"http://{cluster.target.host}:{cluster.target.port}/echo?msg=ProxyOK"
            req = f"GET {target_url} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            writer.write(req.encode("utf-8"))
            await writer.drain()
            raw = await reader.read()
            writer.close()
            await writer.wait_closed()

            head, _, body = raw.partition(b"\r\n\r\n")
            assert b"X-DVPN-Route:" in head
            data = json.loads(body.decode("utf-8"))
            assert data["echo"] == "ProxyOK"
        finally:
            await cluster.stop()

    asyncio.run(run())


def test_e2e_dashboard_http_api():
    from dvpn.dashboard.server import DashboardServer

    async def run():
        cluster = DVPNCluster()
        await cluster.start(proxy_port=0)
        srv = DashboardServer(cluster, host="127.0.0.1", port=0)
        port = await srv.start()
        try:
            # GET /index.html
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            await w.drain()
            html_resp = await r.read()
            w.close()
            await w.wait_closed()
            assert b"200 OK" in html_resp and b"dVPN" in html_resp

            # POST /api/request (2-hop)
            payload = json.dumps({"message": "DashboardTest", "hops": 2}).encode("utf-8")
            r, w = await asyncio.open_connection("127.0.0.1", port)
            req = (
                f"POST /api/request HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8") + payload
            w.write(req)
            await w.drain()
            api_resp = await r.read()
            w.close()
            await w.wait_closed()
            _, _, body = api_resp.partition(b"\r\n\r\n")
            data = json.loads(body.decode("utf-8"))
            assert data["ok"] is True
            assert len(data["route"]) == 2
            assert data["response"]["echo"] == "DashboardTest"
        finally:
            await srv.stop()
            await cluster.stop()

    asyncio.run(run())
