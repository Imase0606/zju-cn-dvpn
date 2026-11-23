"""
一键启动基于区块链的去中心化 VPN (dVPN) 可视化演示集群。
运行方式:
    conda activate dvpn
    python run_demo.py --port 8080
"""

from __future__ import annotations

import argparse
import asyncio
import webbrowser

from dvpn.dashboard.cluster import DVPNCluster
from dvpn.dashboard.server import DashboardServer


async def main(port: int, proxy_port: int, open_browser: bool) -> None:
    cluster = DVPNCluster()
    await cluster.start(proxy_port=proxy_port)

    server = DashboardServer(cluster, host="127.0.0.1", port=port)
    actual_port = await server.start()
    url = f"http://127.0.0.1:{actual_port}"

    print("=" * 68)
    print("  基于区块链的去中心化 VPN (dVPN) 原型系统已启动")
    print("=" * 68)
    print(f"  Web 可视化控制台 : {url}")
    print(f"  本地 HTTP 代理   : http://127.0.0.1:{cluster.client.proxy_port}")
    print(f"  合规内网靶机服务 : http://{cluster.target.host}:{cluster.target.port}")
    print(f"  已上链服务节点数 : {len(cluster.nodes)} 个")
    print("  按 Ctrl+C 停止服务")
    print("=" * 68)

    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()
        await cluster.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="dVPN 交互式可视化 Demo 启动器")
    parser.add_argument("--port", type=int, default=8080, help="Web Dashboard 监听端口")
    parser.add_argument("--proxy-port", type=int, default=10808, help="客户端本地 HTTP 代理端口")
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = parser.parse_args()
    try:
        asyncio.run(main(args.port, args.proxy_port, not args.no_browser))
    except KeyboardInterrupt:
        print("\n已安全关闭 dVPN 演示集群。")
