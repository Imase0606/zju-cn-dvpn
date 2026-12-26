"""
dVPN 自动化网络性能与安全性评估基准套件（对应《实验要求》第 4 项“评估”）：
生成 4 张可直接插入实验报告与答辩 PPT 的高清实验图表至 docs/figures/，
同时导出完整实测 JSON 数据至 docs/figures/benchmark_results.json。

评估维度：
1. fig1_throughput_comparison.png: 不同载荷尺寸下 Direct直连 vs 1-Hop dVPN vs 2-Hop洋葱dVPN 有效吞吐量对比
2. fig2_latency_breakdown.png: 端到端连接建立与转发时延分解（节点发现 / 链上押金 / X25519握手 / 加密数据传输）
3. fig3_state_channel_scaling.png: 链下微支付状态通道 vs 纯链上逐包结算 的链上交易数量与耗时对比
4. fig4_failover_resilience.png: 节点突发性宕机时的自动故障切换（Auto-Failover）响应时间与连续请求稳定性曲线
"""

from __future__ import annotations

import asyncio
import json
import platform
import sys
import time
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from dvpn.blockchain.contracts import DVPNControlPlane
from dvpn.blockchain.models import BandwidthReceipt, Identity, Transaction
from dvpn.net.client import DVPNClient
from dvpn.net.node import DVPNNode
from dvpn.net.target_server import LocalTargetServer

FIG_DIR = ROOT / "docs" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

# 配置中文字体兼容（Windows SimHei / Microsoft YaHei 优先，无中文字体时自动回退 DejaVu Sans）
plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


SAMPLES = 10


async def download(client: DVPNClient, target: LocalTargetServer, kb: int, hops: int) -> Dict:
    """计时覆盖新建连接到释放资源。两种隧道同时计入节点发现和结算。"""
    size = kb * 1024
    path = f"/download?size={size}"
    t0 = time.perf_counter()
    if hops:
        res = await client.http_request(target.host, target.port, path=path, hops=hops,
                                        auto_failover=False)
        timings = res["timings"]
        transfer = res["transfer_ms"]
        body = res["body"]
        status = res["status_line"]
    else:
        reader, writer = await asyncio.open_connection(target.host, target.port)
        try:
            start = time.perf_counter()
            writer.write(f"GET {path} HTTP/1.1\r\nHost: {target.host}:{target.port}\r\n"
                         "Content-Length: 0\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            raw = await reader.read()
            transfer = (time.perf_counter() - start) * 1000
            head, _, body = raw.partition(b"\r\n\r\n")
            status = head.split(b"\r\n")[0].decode()
            timings = {"discover_ms": 0, "escrow_ms": 0, "handshake_ms": 0}
        finally:
            writer.close()
            await writer.wait_closed()
    total = (time.perf_counter() - t0) * 1000
    if status != "HTTP/1.1 200 OK" or len(body) != size:
        raise RuntimeError(f"Incomplete response: {status}, {len(body)} / {size} bytes")
    return {**timings, "transfer_ms": round(transfer, 3), "total_ms": round(total, 3)}


def measure_payments(cp: DVPNControlPlane, client: Identity, provider: Identity) -> Dict:
    """独立计费实验。两组处理相同的 32 KiB 计费单位，均实际扣款，不传输网络载荷。"""
    chain = cp.chain
    price = cp.get_node_by_address(provider.address).price_per_mb
    fee = price / 32
    sc = {"data_mb": [1, 5, 10, 20, 50], "onchain_naive_txs": [], "state_channel_txs": [],
          "naive_overhead_ms": [], "channel_overhead_ms": []}

    def pay_frame():
        balance = chain.get_balance(client.address)
        if balance < fee:
            raise ValueError("Insufficient funds")
        chain.balances[client.address] = round(balance - fee, 8)
        chain.balances[provider.address] = round(chain.get_balance(provider.address) + fee, 8)
        return {"payout": fee}

    for mb in sc["data_mb"]:
        count = mb * 32
        before = chain.get_balance(client.address)
        height = len(chain.blocks)
        start = time.perf_counter()
        for seq in range(1, count + 1):
            tx = Transaction("PAY_FRAME", client.address, client.public_hex,
                             {"provider": provider.address, "frame": seq, "fee": fee},
                             chain.next_nonce(client.address)).sign_with(client)
            chain.commit_transaction(tx, pay_frame)
        sc["naive_overhead_ms"].append(round((time.perf_counter() - start) * 1000, 3))
        sc["onchain_naive_txs"].append(len(chain.blocks) - height)

        middle = chain.get_balance(client.address)
        height = len(chain.blocks)
        start = time.perf_counter()
        sid = cp.open_session_escrow(client, provider.address, deposit=max(1, mb * price))["session_id"]
        for seq in range(1, count + 1):
            receipt = BandwidthReceipt(sid, client.address, provider.address, seq * 32768,
                                       round(seq * fee, 8), seq).sign_with(client)
            if not receipt.verify_with_pubkey(client.public_hex):
                raise RuntimeError("Invalid receipt")
        cp.settle_session(provider, receipt)
        sc["channel_overhead_ms"].append(round((time.perf_counter() - start) * 1000, 3))
        sc["state_channel_txs"].append(len(chain.blocks) - height)
        after = chain.get_balance(client.address)
        expected = round(mb * price, 8)
        if round(before - middle, 8) != expected or round(middle - after, 8) != expected:
            raise RuntimeError("Payment mismatch")
    return sc


async def run_all_benchmarks() -> Dict:
    cp = DVPNControlPlane()
    target = LocalTargetServer("127.0.0.1", 0)
    nodes: List[DVPNNode] = []
    cp.chain.start_validators()
    try:
        await target.start()
        for name, price in [("Node-A", 0.30), ("Node-B", 0.35), ("Node-C", 0.40)]:
            node = DVPNNode(node_id=name, control_plane=cp, price_per_mb=price,
                            grace_window_bytes=512 * 1024)
            await node.start(initial_mint=500.0)
            nodes.append(node)
        client = DVPNClient(cp, label="Bench-Client", initial_balance=5000.0,
                            receipt_interval_bytes=64 * 1024)
        results = {"environment": {"python": platform.python_version(), "os": platform.platform(),
                                   "validators": 3, "samples": SAMPLES, "warmups": 1}}
        print("[1/4] 完整请求吞吐量（含建连与结算）")
        modes = ("direct", "hop1", "hop2")
        sizes = [64, 256, 512, 1024, 2048]
        tp = {"sizes_kb": sizes, "direct_mbps": [], "hop1_mbps": [], "hop2_mbps": [],
              "samples_ms": {}}
        for kb in sizes:
            samples = {mode: [] for mode in modes}
            for n in range(SAMPLES + 1):
                for offset in range(3):
                    hops = (n + offset) % 3
                    row = await download(client, target, kb, hops)
                    if n:
                        samples[modes[hops]].append(row["total_ms"])
            tp["samples_ms"][str(kb)] = samples
            for mode in modes:
                tp[f"{mode}_mbps"].append(round(kb * 8192 / np.mean(samples[mode]) / 1000, 2))
        results["throughput"] = tp

        print("[2/4] 4 KiB 请求时延分解")
        latency = {"samples": {}}
        for hops, mode in enumerate(modes):
            await download(client, target, 4, hops)
            rows = [await download(client, target, 4, hops) for _ in range(SAMPLES)]
            latency["samples"][mode] = rows
            means = {key.removesuffix("_ms"): round(np.mean([r[key] for r in rows]), 3)
                     for key in rows[0]}
            means["other"] = round(means["total"] - sum(means[k] for k in
                                   ("discover", "escrow", "handshake", "transfer")), 3)
            latency[mode] = means
        results["latency_breakdown_ms"] = latency

        print("[3/4] 逐帧提交与签名凭证结算的实际计费开销")
        results["state_channel"] = measure_payments(cp, client.identity, nodes[0].identity)

        print("[4/4] 节点故障与重试")
        crash = 6
        steps = list(range(1, 16))
        failover = {"steps": steps, "crash_step": crash, "latencies_ms": [], "routes": [],
                    "refunds": [], "retries": []}
        primary = cp.get_node_by_address(nodes[0].identity.address)
        for step in steps:
            if step == crash:
                await nodes[0].simulate_crash()
            height = len(cp.chain.blocks)
            r = await client.http_request(target.host, target.port, path=f"/echo?msg=step-{step}",
                                          preferred_route=[primary] if step <= crash else None)
            if json.loads(r["body"])["echo"] != f"step-{step}":
                raise RuntimeError("Incorrect echo")
            failover["latencies_ms"].append(r["total_ms"])
            failover["routes"].append(r["route"][0])
            failover["retries"].append(len(r["failover_events"]))
            failover["refunds"].append(sum(b.transactions[0]["tx_type"] == "REFUND_SESSION"
                                           for b in cp.chain.blocks[height:]))
        results["failover"] = failover
        if failover["retries"][crash - 1] != 1 or failover["routes"][crash - 1] == primary.node_id:
            raise RuntimeError("Failover did not switch to a backup")
        if any(e.status == "OPEN" for e in cp.escrows.values()) or not cp.chain.verify_chain():
            raise RuntimeError("Unfinished sessions or invalid ledger")
        tips = cp.chain.validators.tips
        tip = cp.chain.blocks[-1]
        if len(tips) != 3 or set(tips.values()) != {(tip.index, tip.block_hash)}:
            raise RuntimeError("Replica mismatch")
        results["ledger"] = {"height": tip.index, "synced_replicas": len(tips),
                             "open_escrows": 0, "chain_valid": True}
    finally:
        for node in nodes:
            await node.stop()
        await target.stop()
        cp.chain.close()

    with open(FIG_DIR / "benchmark_results.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    plot_charts(results)
    print(f"评测结果已保存至 {FIG_DIR}")
    return results


def plot_charts(res: Dict) -> None:
    # 图 1：吞吐量对比
    fig, ax = plt.subplots(figsize=(8.2, 4.8), dpi=180)
    tp = res["throughput"]
    x = np.arange(len(tp["sizes_kb"]))
    w = 0.25
    b1 = ax.bar(x - w, tp["direct_mbps"], width=w, label="Direct 无加密直连", color="#64748b")
    b2 = ax.bar(x, tp["hop1_mbps"], width=w, label="1-Hop dVPN (AES-256-GCM)", color="#0284c7")
    b3 = ax.bar(x + w, tp["hop2_mbps"], width=w, label="2-Hop 洋葱 dVPN (双层加密)", color="#7c3aed")
    ax.set_xticks(x)
    ax.set_xticklabels([f"{s} KiB" for s in tp["sizes_kb"]])
    ax.set_ylabel("有效吞吐量 (Mbps)")
    ax.set_xlabel("测试载荷大小 (Payload Size)")
    ax.set_title("图 1　完整请求的有效吞吐量（含建连与连接释放）")
    ax.margins(y=0.22)
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    ax.legend(loc="upper left")
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{h:.0f}", xy=(bar.get_x() + bar.get_width() / 2, h),
                        xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig1_throughput_comparison.png")
    plt.close(fig)

    # 图 2：端到端时延分解堆叠柱状图
    fig, ax = plt.subplots(figsize=(7.6, 4.8), dpi=180)
    lb = res["latency_breakdown_ms"]
    labels = ["Direct 直连", "单跳隧道", "双跳隧道"]
    modes = ("direct", "hop1", "hop2")
    x = np.arange(len(labels))
    totals = np.zeros(len(labels))
    for key, label, color in [
        ("discover", "节点发现与探测", "#0ea5e9"),
        ("escrow", "押金锁定", "#f59e0b"),
        ("handshake", "握手与 CONNECT", "#8b5cf6"),
        ("transfer", "HTTP 收发", "#10b981"),
        ("other", "TCP 建连、关闭与清算等", "#475569"),
    ]:
        values = [lb[mode][key] for mode in modes]
        ax.bar(x, values, 0.48, bottom=totals, label=label, color=color)
        totals += values
    for idx, tot in enumerate(totals):
        ax.text(idx, tot + 0.2, f"{tot:.2f} ms", ha="center", fontweight="bold", fontsize=9)
    ax.set_xticks(x, labels)
    ax.set_ylim(0, max(totals) * 1.18)
    ax.set_ylabel("平均耗时 (ms)")
    ax.set_title(f"图 2　4 KiB 请求时延分解（{SAMPLES} 次均值）")
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    ax.legend(loc="upper left")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_latency_breakdown.png")
    plt.close(fig)

    # 图 3：链下微支付状态通道扩展性对比（对数坐标）
    fig, ax = plt.subplots(figsize=(8.0, 4.8), dpi=180)
    sc = res["state_channel"]
    ax.plot(sc["data_mb"], sc["onchain_naive_txs"], "o-", color="#ef4444", linewidth=2.2,
            label="逐帧计费（每 32 KiB 一笔）")
    ax.plot(sc["data_mb"], sc["state_channel_txs"], "s-", color="#16a34a", linewidth=2.4,
            label="链下凭证（单跳开通与结算）")
    ax.set_yscale("log")
    ax.set_xlabel("单跳等效计费量 (MiB)")
    ax.set_ylabel("所需区块链交易笔数 (对数刻度)")
    ax.set_title("图 3　等量计费的实际交易数")
    ax.grid(True, which="both", linestyle="--", alpha=0.4)
    ax.set_ylim(0.8, 4500)
    ax.legend(loc="center right")
    for xval, y1, y2 in zip(sc["data_mb"], sc["onchain_naive_txs"], sc["state_channel_txs"]):
        ax.annotate(f"{y1} Txs", (xval, y1), xytext=(0, 6), textcoords="offset points", ha="center", fontsize=8, color="#dc2626")
        ax.annotate(f"{y2} Txs", (xval, y2), xytext=(0, -13), textcoords="offset points", ha="center", fontsize=8, color="#15803d")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig3_state_channel_scaling.png")
    plt.close(fig)

    # 图 4：故障注入与自动切换（Auto-Failover）恢复曲线
    fig, ax = plt.subplots(figsize=(8.2, 4.6), dpi=180)
    fo = res["failover"]
    ax.plot(fo["steps"], fo["latencies_ms"], "o-", color="#2563eb", linewidth=2.0, markersize=6)
    cs = fo["crash_step"]
    ax.axvline(cs, color="#ef4444", linestyle="--", linewidth=1.6, label=f"第 {cs} 次请求: 主节点 Node-A 突发宕机")
    ax.scatter([cs], [fo["latencies_ms"][cs - 1]], color="#ef4444", s=95, zorder=5)
    ax.annotate(
        f"自动重路由至 {fo['routes'][cs - 1]}\n含重试的请求耗时 {fo['latencies_ms'][cs - 1]:.1f} ms",
        xy=(cs, fo["latencies_ms"][cs - 1]),
        xytext=(cs + 1.4, fo["latencies_ms"][cs - 1] * 0.92),
        arrowprops=dict(arrowstyle="->", color="#ef4444"),
        fontsize=9,
        bbox=dict(boxstyle="round,pad=0.3", fc="#fef2f2", ec="#ef4444"),
    )
    ax.set_xlabel("连续加密 HTTP 请求序号")
    ax.set_ylabel("请求端到端总延迟 (ms)")
    ax.set_title("图 4　主节点断线前后的单跳请求时延")
    ax.set_xticks(fo["steps"])
    ax.grid(True, linestyle="--", alpha=0.45)
    ax.set_ylim(0, max(fo["latencies_ms"]) * 1.28)
    ax.legend(loc="upper right")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig4_failover_resilience.png")
    plt.close(fig)


if __name__ == "__main__":
    asyncio.run(run_all_benchmarks())
