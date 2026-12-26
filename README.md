# 基于区块链的去中心化 VPN (dVPN) 原型系统

> 浙江大学《计算机网络》期末课程项目（基础类选题 6：去中心化 VPN）  
> 合规声明：本项目严格运行于本地虚拟网络 / 局域网安全加密隧道测试拓扑（内网安全互联），严格遵守国家法律法规与学校管理规定。

## 一、 项目简介与核心特性

针对传统中心化 VPN 面临的**单点故障（SPOF）**、**中心化节点目录与日志隐私风险**、**缺乏开放节点激励机制**三大痛点，本项目设计并实现了一套**控制平面与数据平面分离**的去中心化 VPN（dVPN）原型系统：

1. **区块链控制平面（`dvpn/blockchain/`）**：
   - **去中心化身份与账本（`chain.py` / `models.py`）**：由协调进程负责交易排序和执行合约，三个本地子进程各自校验签名、Nonce、Merkle 根和前驱哈希。至少两个验证者签名后才允许执行，已提交区块同步到各副本。
   - **节点质押注册合约（`NodeRegistryContract`）**：服务节点必须质押最低门限 Token（防女巫攻击 Sybil Resistance）并将公钥与端点注册上链，供客户端选路和核对节点公钥。
   - **链下微支付状态通道合约（`SessionEscrowContract`）**：客户端建连前在链上锁定押金，隧道通信期间按流量周期性向节点发送 `Ed25519` 签名递增流量凭证（`BandwidthReceipt`）；会话结束时仅需提交最后一张最高额度凭证上链一键结算，**将链上交易数量从 $O(N)$ 降至常数 $O(1)$（成功时每跳 2 笔，双跳共 4 笔）**。
   - **异常清算**：握手被接管前可由客户端撤销，接管后由指定节点提交有效凭证结算，无凭证则退还押金。重复退款会被拒绝。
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

**实验边界**：客户端、转发节点和靶机通过本机 TCP 通信。项目提供 HTTP 代理及流式接口，不接管系统 IP 路由。三个验块进程使用独立内存，协调进程持有实验密钥和合约状态。该模型依赖可信协调进程，不具备跨主机容错或持久化恢复能力。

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

### 1. 启动本地实验集群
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
python -m pytest -v
# 单独验证验块进程停机、拒写和恢复补链
python -m pytest -v tests/test_blockchain_contracts.py -k validator_quorum
```

### 3. 运行自动化性能基准评测并生成图表
```bash
conda activate dvpn
python benchmarks/evaluate.py
```
该命令会覆盖 `docs/figures/` 下的 4 张图表和 `benchmark_results.json`，报告中的数值对应随附的实测记录。每种网络模式预热一次、采样十次，统计含建连和关闭的完整请求耗时。计费实验独立执行逐帧付款与状态通道交易，50 MiB 表示等效计费量。复测时请保留原始数据，图表依赖系统中文字体。

---

## 四、 工程目录结构

```text
├── dvpn/
│   ├── blockchain/          # 账本、validators.py 多进程验块、交易模型与合约
│   ├── net/                 # X25519/AES-256-GCM 加密、线协议、节点服务端、智能选路客户端、本地靶机
│   └── dashboard/           # 虚拟集群编排、异步 HTTP 服务器、Web 实时可视化控制台
├── tests/                   # 密码学、智能合约与端到端隧道/故障切换自动化测试
├── benchmarks/              # 自动化性能评估与 Matplotlib 绘图脚本
├── docs/
│   ├── figures/             # 评测自动生成的 4 张高清性能分析图
│   └── 实验报告-基于区块链的去中心化VPN.md
├── run_demo.py              # 一键演示启动器
├── environment.yml          # Conda 专用环境配置
└── requirements.txt         # Python 依赖列表
```
