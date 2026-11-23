# 基于区块链的去中心化 VPN (dVPN) 原型系统

> 浙江大学《计算机网络》期末课程项目（基础类选题 6：去中心化 VPN）  
> 合规声明：本项目严格运行于本地虚拟网络 / 局域网安全加密隧道测试拓扑（内网安全互联），严格遵守国家法律法规与学校管理规定。

## 一、 项目简介与核心特性

针对传统中心化 VPN 面临的**单点故障（SPOF）**、**中心化节点目录与日志隐私风险**、**缺乏开放节点激励机制**三大痛点，本项目设计并实现了一套**控制平面与数据平面分离**的去中心化 VPN（dVPN）原型系统：

1. **区块链控制平面（`dvpn/blockchain/`）**：
   - **去中心化身份与账本（`chain.py` / `models.py`）**：基于 `Ed25519` 公私钥对派生去中心化地址，结合 `Merkle Root` 与 `SHA-256` 区块哈希链实现防篡改账本。
   - **节点质押注册合约（`NodeRegistryContract`）**：服务节点必须质押最低门限 Token（防女巫攻击 Sybil Resistance）并将公钥与端点注册上链，彻底消除中心化目录服务器与 CA 依赖。
   - **链下微支付状态通道合约（`SessionEscrowContract`）**：客户端建连前在链上锁定押金，隧道通信期间按流量周期性向节点发送 `Ed25519` 签名递增流量凭证（`BandwidthReceipt`）；会话结束时仅需提交最后一张最高额度凭证上链一键结算，**将链上交易数量从 $O(N)$ 降至常数 $O(1)$（仅 2 笔/会话）**。
   - **QoS 信誉与质押罚没合约（`ReputationContract`）**：客户端上报异常掉线节点后，合约自动扣减信誉分并罚没部分质押金（Slashing）。

2. **现代密码学数据平面（`dvpn/net/`）**：
   - **1-RTT 双向认证前向安全握手（`crypto.py`）**：`X25519 (ECDH)` 临时密钥交换 + `Ed25519` 链上公钥验签（防中间人攻击 MITM） + `HKDF-SHA256` 派生双向独立会话密钥。
   - **自定义二进制帧协议与 AEAD 认证加密（`protocol.py`）**：24 字节定长帧头 + `AES-256-GCM` 认证加密 + 严格递增 `SeqNum` 防重放攻击。
   - **1-Hop 高速隧道 & 2-Hop 双层洋葱隐私隧道（`node.py` / `client.py`）**：2-Hop 模式下外层加密通道嵌套内层端到端加密握手（`AES-GCM(K1, AES-GCM(K2, Data))`），中继节点不可见明文与最终目标，出口节点不可见客户端真实来源。
   - **QoS 感知智能选路 + 欠费熔断防白嫖 + 秒级故障自动切换（Auto-Failover）**。

3. **可视化控制台与自动化评估套件（`dvpn/dashboard/` & `benchmarks/`）**：
   - 实时网络拓扑动画、AES-256-GCM 密文与明文抓包透视窗、区块链浏览器、一键故障注入与防白嫖演示。
   - 一键运行自动化性能基准评测，生成吞吐量、时延分解、状态通道扩展性与故障切换恢复 4 张高清图表。

---

## 二、 环境搭建（专用 Conda 环境）

```bash
# 方式 1：使用 environment.yml 一键创建
conda env create -f environment.yml
conda activate dvpn

# 方式 2：手动创建并安装依赖
conda create -n dvpn python=3.11 pip -y
conda activate dvpn
pip install -r requirements.txt
```

---

## 三、 快速运行

### 1. 一键启动 Web 可视化控制台（推荐用于 15 分钟课堂 Demo）
```bash
conda activate dvpn
python run_demo.py --port 8080
```
启动后浏览器访问 `http://127.0.0.1:8080`，即可实时体验：
- 1-Hop 高速加密消息/流传输 与 2-Hop 双层洋葱加密传输
- 线上 `AES-256-GCM` 密文与节点视角载荷实时抓包对比
- 主节点突发宕机故障注入 + 去中心化自动重路由切换（Auto-Failover）与链上质押罚没
- 恶意客户端拒发微支付凭证触发防白嫖熔断拦截
- 同时在本地 `http://127.0.0.1:10808` 暴露真实 HTTP 代理端口可供 `curl` 测试

### 2. 运行全部单元测试与端到端集成测试
```bash
conda activate dvpn
pytest -v
```

### 3. 运行自动化性能基准评测并生成图表
```bash
conda activate dvpn
python benchmarks/evaluate.py
```
运行后将在 `docs/figures/` 目录输出 4 张实验图表及 `benchmark_results.json` 原始数据。

---

## 四、 工程目录结构

```text
├── dvpn/
│   ├── blockchain/          # 区块链账本、Ed25519 交易模型、质押/微支付/信誉智能合约
│   ├── net/                 # X25519/AES-256-GCM 加密、线协议、节点服务端、智能选路客户端、本地靶机
│   └── dashboard/           # 虚拟集群编排、异步 HTTP 服务器、Web 实时可视化控制台
├── tests/                   # 密码学、智能合约与端到端隧道/故障切换自动化测试
├── benchmarks/              # 自动化性能评估与 Matplotlib 绘图脚本
├── docs/
│   ├── figures/             # 评测自动生成的 4 张高清性能分析图
│   ├── 实验报告-基于区块链的去中心化VPN.md
│   └── Presentation_PPT大纲与15分钟演示脚本.md
├── run_demo.py              # 一键演示启动器
├── environment.yml          # Conda 专用环境配置
└── requirements.txt         # Python 依赖列表
```
