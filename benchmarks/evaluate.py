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
from dvpn.net.client import DVPNClient
from dvpn.net.node import DVPNNode
from dvpn.net.target_server import LocalTargetServer

FIG_DIR = ROOT / "docs" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

# 配置中文字体兼容（Windows SimHei / Microsoft YaHei 优先，无中文字体时自动回退 DejaVu Sans）
plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


async def direct_http_download(host: str, port: int, size_bytes: int) -> float:
    """无 VPN 加密直连下载耗时（ms）。"""
    t0 = time.perf_counter()
    reader, writer = await asyncio.open_connection(host, port)
    req = f"GET /download?size={size_bytes} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    writer.write(req.encode("utf-8"))
    await writer.drain()
    data = await reader.read()
    writer.close()
    await writer.wait_closed()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert len(data) >= size_bytes
    return elapsed_ms


async def run_all_benchmarks() -> Dict:
    control_plane = DVPNControlPlane()
    target = LocalTargetServer("127.0.0.1", 0)
    await target.start()

    # 构建低人为延迟的纯协议开销测试拓扑（真实反映加密、分帧与区块链状态通道开销）
    nodes: List[DVPNNode] = []
    node_specs = [
        ("Node-A", "Lab-East", 0.30, 0.0),
        ("Node-B", "Lab-West", 0.35, 0.0),
        ("Node-C", "Lab-North", 0.40, 0.0),
    ]
    for nid, reg, price, lat in node_specs:
        n = DVPNNode(
            node_id=nid,
            control_plane=control_plane,
            host="127.0.0.1",
            port=0,
            region=reg,
            price_per_mb=price,
            artificial_latency_ms=lat,
            grace_window_bytes=512 * 1024,
        )
        await n.start(initial_mint=500.0)
        nodes.append(n)

    client = DVPNClient(
        control_plane=control_plane,
        label="Bench-Client",
        initial_balance=5000.0,
        receipt_interval_bytes=64 * 1024,
    )

    results: Dict = {}

    try:
        # ---------- 实验 1：不同载荷大小下的吞吐量对比 ----------
        print("[1/4] 正在测试吞吐量 (Direct vs 1-Hop vs 2-Hop Onion)...")
        sizes_kb = [64, 256, 512, 1024, 2048]
        direct_mbps, hop1_mbps, hop2_mbps = [], [], []
        route1 = [control_plane.get_node_by_address(nodes[0].identity.address)]
        route2 = [
            control_plane.get_node_by_address(nodes[0].identity.address),
            control_plane.get_node_by_address(nodes[1].identity.address),
        ]

        for kb in sizes_kb:
            size_b = kb * 1024
            # 预热 + 取 3 次均值
            d_times, h1_times, h2_times = [], [], []
            for _ in range(3):
                d_times.append(await direct_http_download(target.host, target.port, size_b))
                r1 = await client.http_request(
                    target.host, target.port, path=f"/download?size={size_b}", hops=1, preferred_route=route1
                )
                h1_times.append(r1["transfer_ms"])
                r2 = await client.http_request(
                    target.host, target.port, path=f"/download?size={size_b}", hops=2, preferred_route=route2
                )
                h2_times.append(r2["transfer_ms"])

            bits = size_b * 8
            direct_mbps.append(round(bits / (np.mean(d_times) / 1000.0) / 1e6, 2))
            hop1_mbps.append(round(bits / (np.mean(h1_times) / 1000.0) / 1e6, 2))
            hop2_mbps.append(round(bits / (np.mean(h2_times) / 1000.0) / 1e6, 2))

        results["throughput"] = {
            "sizes_kb": sizes_kb,
            "direct_mbps": direct_mbps,
            "hop1_mbps": hop1_mbps,
            "hop2_mbps": hop2_mbps,
        }

        # ---------- 实验 2：连接建立与端到端时延分解 ----------
        print("[2/4] 正在测试连接建立与端到端时延分解...")
        h1_disc, h1_esc, h1_hs, h1_xfer = [], [], [], []
        h2_disc, h2_esc, h2_hs, h2_xfer = [], [], [], []
        direct_rtt = []

        for _ in range(10):
            direct_rtt.append(await direct_http_download(target.host, target.port, 4096))
            r1 = await client.http_request(target.host, target.port, path="/download?size=4096", hops=1)
            h1_disc.append(r1["timings"]["discover_ms"])
            h1_esc.append(r1["timings"]["escrow_ms"])
            h1_hs.append(r1["timings"]["handshake_ms"])
            h1_xfer.append(r1["transfer_ms"])

            r2 = await client.http_request(target.host, target.port, path="/download?size=4096", hops=2)
            h2_disc.append(r2["timings"]["discover_ms"])
            h2_esc.append(r2["timings"]["escrow_ms"])
            h2_hs.append(r2["timings"]["handshake_ms"])
            h2_xfer.append(r2["transfer_ms"])

        results["latency_breakdown_ms"] = {
            "direct_total": round(float(np.mean(direct_rtt)), 3),
            "hop1": {
                "discover": round(float(np.mean(h1_disc)), 3),
                "escrow": round(float(np.mean(h1_esc)), 3),
                "handshake": round(float(np.mean(h1_hs)), 3),
                "transfer": round(float(np.mean(h1_xfer)), 3),
            },
            "hop2": {
                "discover": round(float(np.mean(h2_disc)), 3),
                "escrow": round(float(np.mean(h2_esc)), 3),
                "handshake": round(float(np.mean(h2_hs)), 3),
                "transfer": round(float(np.mean(h2_xfer)), 3),
            },
        }

        # ---------- 实验 3：链下微支付状态通道 vs 逐帧上链交易开销 ----------
        print("[3/4] 正在评估链下状态通道微支付扩展性...")
        data_mb_list = [1, 5, 10, 20, 50]
        # 假设每 32KB 一个数据帧：纯链上逐帧计费需要 (MB * 1024 / 32) = 32*MB 笔链上交易
        onchain_naive_txs = [int(mb * 32) for mb in data_mb_list]
        # 状态通道方案：无论传输多少 MB，整个会话仅需 2 笔链上交易（1 OpenEscrow + 1 SettleSession）
        state_channel_txs = [2 for _ in data_mb_list]

        # 实测单笔签名链上交易提交耗时（ms）
        t_tx0 = time.perf_counter()
        n_sample = 20
        for _ in range(n_sample):
            control_plane.report_node_qos(client.identity, nodes[2].identity.address, True, 2.0)
        single_tx_ms = ((time.perf_counter() - t_tx0) * 1000.0) / n_sample

        results["state_channel"] = {
            "data_mb": data_mb_list,
            "onchain_naive_txs": onchain_naive_txs,
            "state_channel_txs": state_channel_txs,
            "measured_single_tx_ms": round(single_tx_ms, 3),
            "naive_overhead_ms": [round(t * single_tx_ms, 1) for t in onchain_naive_txs],
            "channel_overhead_ms": [round(t * single_tx_ms, 1) for t in state_channel_txs],
        }

        # ---------- 实验 4：节点突发性宕机自动故障切换（Failover）连续性曲线 ----------
        print("[4/4] 正在测试节点故障注入与自动重路由恢复曲线...")
        seq_latencies = []
        seq_nodes = []
        crash_step = 6

        for step in range(1, 16):
            if step == crash_step:
                await nodes[0].simulate_crash()
            # 模拟客户端持续向最优节点发请求（宕机前走 Node-A，第 6 步发生宕机触发自动 Failover）
            pref = [control_plane.get_node_by_address(nodes[0].identity.address)] if step <= crash_step else None
            r = await client.http_request(
                target.host,
                target.port,
                path=f"/echo?msg=step-{step}",
                hops=1,
                preferred_route=pref,
                auto_failover=True,
            )
            seq_latencies.append(round(r["total_ms"], 2))
            seq_nodes.append(r["route"][0])

        await nodes[0].recover()
        results["failover"] = {
            "steps": list(range(1, 16)),
            "crash_step": crash_step,
            "latencies_ms": seq_latencies,
            "routes": seq_nodes,
        }

    finally:
        for n in nodes:
            await n.stop()
        await target.stop()

    # 保存原始数据
    with open(FIG_DIR / "benchmark_results.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    # 绘图
    plot_charts(results)
    print(f"评估完成！全部 4 张高清图表及数据已保存至: {FIG_DIR}")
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
    ax.set_xticklabels([f"{s} KB" for s in tp["sizes_kb"]])
    ax.set_ylabel("有效吞吐量 (Mbps)")
    ax.set_xlabel("测试载荷大小 (Payload Size)")
    ax.set_title("图 1：不同载荷下 Direct 直连、单跳 dVPN 与双跳洋葱 dVPN 吞吐量对比")
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    ax.legend()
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
    labels = ["Direct 直连\n(4KB HTTP)", "1-Hop dVPN\n(链上发现+单跳握手)", "2-Hop 洋葱 dVPN\n(链上发现+双层握手)"]
    disc = [0.0, lb["hop1"]["discover"], lb["hop2"]["discover"]]
    escr = [0.0, lb["hop1"]["escrow"], lb["hop2"]["escrow"]]
    hs = [0.0, lb["hop1"]["handshake"], lb["hop2"]["handshake"]]
    xfer = [lb["direct_total"], lb["hop1"]["transfer"], lb["hop2"]["transfer"]]

    x = np.arange(len(labels))
    w = 0.48
    p1 = ax.bar(x, disc, w, label="区块链节点发现 + RTT 探测", color="#0ea5e9")
    p2 = ax.bar(x, escr, w, bottom=disc, label="链上押金锁定 (OpenEscrow)", color="#f59e0b")
    b_hs = np.array(disc) + np.array(escr)
    p3 = ax.bar(x, hs, w, bottom=b_hs, label="X25519 + Ed25519 加密握手", color="#8b5cf6")
    b_xf = b_hs + np.array(hs)
    p4 = ax.bar(x, xfer, w, bottom=b_xf, label="加密数据帧转发 (4KB)", color="#10b981")

    totals = b_xf + np.array(xfer)
    for idx, tot in enumerate(totals):
        ax.text(idx, tot + 0.25, f"{tot:.2f} ms", ha="center", fontweight="bold", fontsize=9)

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("平均耗时 (ms)")
    ax.set_title("图 2：dVPN 连接建立与端到端请求时延分解（10 次运行均值）")
    ax.grid(axis="y", linestyle="--", alpha=0.45)
    ax.legend(loc="upper left")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_latency_breakdown.png")
    plt.close(fig)

    # 图 3：链下微支付状态通道扩展性对比（对数坐标）
    fig, ax = plt.subplots(figsize=(8.0, 4.8), dpi=180)
    sc = res["state_channel"]
    ax.plot(sc["data_mb"], sc["onchain_naive_txs"], "o-", color="#ef4444", linewidth=2.2,
            label="传统逐帧链上计费 (32KB/Tx)")
    ax.plot(sc["data_mb"], sc["state_channel_txs"], "s-", color="#16a34a", linewidth=2.4,
            label="本文链下微支付状态通道 (Open + Final Settle)")
    ax.set_yscale("log")
    ax.set_xlabel("单次 VPN 会话累计传输流量 (MB)")
    ax.set_ylabel("所需区块链交易笔数 (对数刻度)")
    ax.set_title("图 3：链下微支付状态通道与逐帧链上计费的区块链交易开销对比")
    ax.grid(True, which="both", linestyle="--", alpha=0.4)
    ax.legend()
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
        f"自动重路由至 {fo['routes'][cs - 1]}\n总恢复耗时 {fo['latencies_ms'][cs - 1]:.1f} ms",
        xy=(cs, fo["latencies_ms"][cs - 1]),
        xytext=(cs + 1.4, fo["latencies_ms"][cs - 1] * 0.92),
        arrowprops=dict(arrowstyle="->", color="#ef4444"),
        fontsize=9,
        bbox=dict(boxstyle="round,pad=0.3", fc="#fef2f2", ec="#ef4444"),
    )
    ax.set_xlabel("连续加密 HTTP 请求序号")
    ax.set_ylabel("请求端到端总延迟 (ms)")
    ax.set_title("图 4：主节点突发宕机时的去中心化自动故障切换（Auto-Failover）恢复表现")
    ax.set_xticks(fo["steps"])
    ax.grid(True, linestyle="--", alpha=0.45)
    ax.legend(loc="upper right")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig4_failover_resilience.png")
    plt.close(fig)


if __name__ == "__main__":
    asyncio.run(run_all_benchmarks())
