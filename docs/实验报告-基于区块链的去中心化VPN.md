# 计算机网络期末项目实验报告：基于区块链的去中心化 VPN (dVPN) 设计与实现

> **课程名称**：计算机网络  
> **项目选题**：基础类第 6 题 —— 基于区块链的去中心化 VPN（distributed Virtual Private Network, dVPN）  
> **合 规 声 明**：本实验严格遵循国家法律法规、公序良俗及浙江大学校园网管理规定，所有测试流量与节点拓扑均部署并运行于本地虚拟网络（`127.0.0.1` 回环/局域网合规靶机环境），仅用于学术研究虚拟专网加密隧道协议、多跳洋葱路由与区块链控制平面机理。

---

## 摘要

传统虚拟专用网络（VPN）依赖中心化服务器承担用户认证、节点目录分发与流量中转，天然面临单点故障（SPOF）、中心化元数据与日志隐私泄露、以及带宽供给缺乏开放激励等结构性缺陷。为解决上述问题，本项目设计并实现了一套**控制平面与数据平面分离**的基于区块链的去中心化 VPN（dVPN）原型系统。

在**控制平面**，系统基于 `Ed25519` 去中心化身份、Merkle Tree 与 SHA-256 链式哈希账本构建了节点质押注册合约（`NodeRegistryContract`）、会话押金与微支付结算合约（`SessionEscrowContract`）及 QoS 信誉罚没合约（`ReputationContract`），彻底消除中心化目录服务器与 CA 机构依赖；针对区块链吞吐量受限与确认延迟高无法逐包计费的痛点，引入了**链上押金托管 + 链下签名递增流量凭证（State Channel Bandwidth Receipts）**机制，使单次会话的链上交易开销恒定为常数 $O(1)$（仅 2 笔）。在**数据平面**，系统设计了 24 字节自定义二进制线协议，结合 `X25519 (ECDH)` 临时密钥交换与链上锚定 `Ed25519` 公钥的 1-RTT 双向认证握手，采用 `AES-256-GCM` 认证加密实现前向安全与防重放攻击，并支持 **1-Hop 高速加密隧道**、**2-Hop 双层洋葱隐私隧道**、**QoS 感知智能选路**、**信用反压防白嫖熔断**及**节点宕机自动故障切换（Auto-Failover）**。

通过 9 项自动化单元与端到端集成测试及 4 组量化网络性能基准评测验证：本原型系统在 1-Hop 与 2-Hop 洋葱模式下有效吞吐分别可达 **232.26 Mbps** 与 **119.84 Mbps**，4 KB 请求含链上发现与加密握手总耗时分别为 **11.77 ms** 与 **19.09 ms**；在 50 MB 传输场景下，状态通道微支付机制将链上交易笔数从 1,600 笔降至 2 笔（降低 **99.875%**）；主节点突发宕机时可在 **75.77 ms** 内自动完成故障检测、链上质押罚没并重路由恢复业务。

---

## 一、 引言与理论基础

### 1.1 传统 VPN 与去中心化 VPN (dVPN) 的基本概念

虚拟专用网络（Virtual Private Network, VPN）的核心思想是在不可信的公共网络（如互联网）之上，通过密码学隧道协议（如 IPsec、OpenVPN、WireGuard）构建一条逻辑上隔离的安全私有通信链路，确保通信数据的机密性、完整性与端点身份可信性。

然而，传统商业或企业级中心化 VPN 架构在信任模型与网络鲁棒性上存在三类固有缺陷：
1. **单点故障（Single Point of Failure, SPOF）**：用户认证服务器、节点列表下发服务及中心网关一旦遭遇硬件宕机或 DDoS 攻击，整个 VPN 网络将陷入瘫痪。
2. **中心化信任与隐私隐患**：用户必须无条件信任中心化运营方不会记录连接日志、不会篡改路由或关联用户真实 IP 与访问目标，存在“蜜罐化”与数据滥用风险。
3. **封闭的带宽供给模型**：网络带宽资源完全由单一运营商采购和维护，难以低信任成本地吸纳全球分布式节点的闲置带宽。

去中心化 VPN（distributed / decentralized VPN, **dVPN**）将点对点（P2P）覆盖网络与区块链技术相结合：网络中的任意节点均可通过质押资产注册成为中继（Relay）或出口（Exit）带宽提供者，由区块链共识账本替代中心化目录与计费服务器，用户端直接从链上发现节点、验证公钥并建立点对点加密（乃至多跳洋葱加密）隧道，从而在去信任环境下实现抗审查、高可用与自激励的虚拟专网服务。

### 1.2 现有主流 dVPN 实现方案调研与对比

为了深入理解业界与学术界对 dVPN 的工程实践，我们调研了当前最具代表性的 4 个主流去中心化 VPN/隐私网络项目，并与本项目设计的原型方案进行了多维度对比：

| 对比维度 | **Sentinel** | **Mysterium Network** | **Orchid** | **Nym** | **本项目 dVPN 原型** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **底层区块链** | Cosmos SDK 独立应用链 | Ethereum / Polygon (L2) | Ethereum (ERC-20) | Cosmos / Nyx 链 | 轻量级 PoA 联盟链（Merkle + Ed25519） |
| **节点发现方式** | 链上节点注册表模块 | 链上注册 + 发现服务 | 链上质押目录合约（Stake-weighted） | 链上目录权威 + 质押集合 | 链上 `NodeRegistryContract` 全去中心化发现 |
| **数据平面协议** | WireGuard / V2Ray | WireGuard (UDP) | 自定义 WebRTC / 隧道协议 | Sphinx 混合网络（Mixnet） | 自定义 24B 帧协议 + `X25519/AES-256-GCM` |
| **微支付结算机制** | 按流量/时长订阅上链 | Hermes 链下微支付状态通道 | 概率微支付纳米支票（Probabilistic Nanopayments） | 节点混合挖矿奖励 + 凭证 | 链上押金托管 + 链下签名递增流量凭证（$O(1)$ 结算） |
| **隐私路由特性** | 单跳为主（支持多跳规划） | 住宅 IP 点对点单跳 | 支持用户自定义多跳洋葱路由 | 强制 3 跳 + 诱饵流量抗关联 | 支持 1-Hop 高速模式 & 2-Hop 双层洋葱模式切换 |
| **容错与激励约束** | 链上心跳监控 | 节点信誉评分 | 质押权重决定被选中概率 | 质押惩罚机制 | 实测 QoS 智能选路 + 宕机自动 Failover 与质押罚没 |

通过调研可以提炼出构建实用化 dVPN 的两条核心架构原则：
- **控制面与数据面严格解耦**：区块链只负责低频、高信任共识操作（节点公钥注册、质押、押金锁定与最终结算），绝不让高频网络数据包直接上链。
- **状态通道/链下微支付是必选项**：Mysterium 的 Hermes 通道与 Orchid 的概率微支付均证明，必须将按字节计费转移至链下签名凭证，才能消除区块链出块延迟对网络吞吐量的致命拖累。

### 1.3 区块链与现代密码学基础

本系统在设计中融合了以下核心计算机网络与区块链密码学原语：
1. **Ed25519 数字签名与去中心化地址**：采用基于 Curve25519 的爱德华兹曲线签名算法，兼具极快验签速度与 64 字节短签名特性。节点和客户端的去中心化地址直接由公钥哈希派生（`0x + SHA256(Ed25519_Pub)[:20]`），无需中心化 CA 签发 X.509 证书。
2. **Merkle Tree 与链式哈希账本**：每个区块内所有交易哈希递归构造二叉树根哈希（`merkle_root`），并与前驱区块哈希（`prev_hash`）共同参与当前区块哈希计算，任何历史交易记录的微弱篡改都会导致全链完整性校验（`verify_chain()`）立即失败。
3. **X25519 (ECDH) + HKDF-SHA256 前向安全密钥协商**：每次建立隧道会话时，客户端与服务端均临时生成一次性 `X25519` 密钥对计算共享密钥，并结合握手抄本哈希（Transcript Hash）经 `HKDF-SHA256` 派生出发送与接收两个方向独立的 256 位会话密钥（`c2s_key`、`s2c_key`）。即使长期身份私钥未来泄露，历史抓包密文也无法被回溯解密（Perfect Forward Secrecy, PFS）。
4. **AES-256-GCM 认证加密（AEAD）**：同时提供机密性（CTR 加密）与完整性认证（GMAC 16 字节认证标签），并将帧元数据 `(SessionID, SeqNum, FrameType)` 绑定为附加认证数据（AAD），抵御密文篡改与协议降级攻击。

---

## 二、 系统架构与核心模块设计

### 2.1 总体架构：控制平面与数据平面分离

系统分为**区块链控制平面**、**加密网络数据平面**和**可视化监控与评估层**三大部分，整体交互闭环如下：

```mermaid
flowchart TB
    subgraph ControlPlane["区块链控制平面 (dvpn/blockchain/)"]
        BC["Blockchain Ledger & Smart Contracts<br/>NodeRegistry / SessionEscrow / Reputation"]
    end

    subgraph DataPlane["dVPN 加密数据平面 (dvpn/net/)"]
        Client["dVPN Client<br/>QoS智能选路 + 本地HTTP代理"]
        Relay["Relay Node (外层洋葱 K1)<br/>仅转发密文，不可见明文与目标"]
        Exit["Exit Node (内层洋葱 K2)<br/>解密访问目标，不可见真实客户端"]
        Target["Intranet Target Server<br/>本地合规内网靶机服务"]
    end

    Relay -- "1. 质押Token并上链注册公钥/Endpoint" --> BC
    Exit -- "1. 质押Token并上链注册公钥/Endpoint" --> BC
    Client -- "2. 链上发现节点 & 锁定会话押金(OpenEscrow)" --> BC
    Client <-->|"3. 并发PING测RTT & 1-RTT X25519+Ed25519握手"| Relay
    Client ===>|"4. AES-256-GCM 加密帧 (支持1-Hop / 2-Hop洋葱嵌套)"| Relay
    Relay ===>|"剥离外层K1并中继内层K2密文"| Exit
    Exit -->|"5. 剥离内层K2访问靶机"| Target
    Client -.->|"6. 链下周期性发送Ed25519签名流量凭证(BandwidthReceipt)"| Exit
    Exit -- "7. 会话结束提交最高额度凭证上链结算(SettleSession)" --> BC
```

### 2.2 区块链控制平面与三大智能合约设计

控制平面代码位于 `dvpn/blockchain/`（[models.py](file:///d:/develop/computer%20internet/project/dvpn/blockchain/models.py)、[chain.py](file:///d:/develop/computer%20internet/project/dvpn/blockchain/chain.py)、[contracts.py](file:///d:/develop/computer%20internet/project/dvpn/blockchain/contracts.py)），每笔状态变更均需验证发送者 `Ed25519` 签名与严格递增 `Nonce` 后打包出块：

1. **节点质押注册合约（`NodeRegistryContract`）**：
   - **防女巫攻击（Sybil Resistance）**：要求任何服务节点注册时必须锁定不少于 `MIN_PROVIDER_STAKE = 50.0 Token` 的质押金，抬高攻击者批量伪造虚假节点的经济成本。
   - 节点元数据包含 `node_id`、`address`、`public_key`（链上信任根）、`host:port`、`region`、`role`（`exit`/`relay`/`both`）、`price_per_mb`、`bandwidth_mbps` 与动态信誉分 `reputation`。
2. **会话押金托管与链下微支付结算合约（`SessionEscrowContract`）**：
   - **建连前锁定押金（`open_session_escrow`）**：客户端为目标节点锁定预存押金 `deposit`，智能合约记录 `SessionEscrow(status="OPEN")` 并签发唯一 `session_id`。
   - **传输期链下微支付凭证（`BandwidthReceipt`）**：数据转发期间，客户端每累计传输一定字节（如 16 KB ~ 64 KB）即向节点发送一张递增的签名支票：
     $$\text{Receipt} = \langle \text{SessionID},\ \text{ClientAddr},\ \text{ProviderAddr},\ \text{TotalBytes},\ \text{AmountDue},\ \text{Nonce},\ \text{Sig}_{\text{Ed25519}} \rangle$$
   - **会话结束一键结算（`settle_session`）**：节点仅将**最后一张最高 Nonce 的签名凭证**提交至合约。合约验证客户端 `Ed25519` 签名无误且提交者为指定服务节点后，按实际流量将费用划转至服务节点账户，将剩余押金精准退还客户端，并正向累加节点信誉分（`+0.8`）。
3. **QoS 信誉反馈与质押罚没合约（`ReputationContract`）**：
   - 当客户端检测到服务节点突发宕机或连接异常时，向链上提交 `report_node_qos(success=False)`。合约立即扣减故障节点 **12 分信誉**并**罚没 5.0 Token 质押金（Slashing）**；当节点信誉跌破 `30.0` 时自动将其踢出活跃节点池，实现去中心化自治净化。

### 2.3 数据平面线协议与 1-RTT 双向认证握手

数据平面代码位于 `dvpn/net/`（[crypto.py](file:///d:/develop/computer%20internet/project/dvpn/net/crypto.py)、[protocol.py](file:///d:/develop/computer%20internet/project/dvpn/net/protocol.py)、[node.py](file:///d:/develop/computer%20internet/project/dvpn/net/node.py)、[client.py](file:///d:/develop/computer%20internet/project/dvpn/net/client.py)）。

#### （1）24 字节定长二进制帧协议头
为解决 TCP 字节流粘包与多协议帧复用问题，设计了 24 字节网络字节序（Big-Endian, `!4sBBHQII`）帧头：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Magic = "DVPN" (4 Bytes)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Version (1B)  | FrameType(1B) |          Flags (2B)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                      SessionID (8 Bytes)                      +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       SeqNum (4 Bytes)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     PayloadLen (4 Bytes)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               Payload (Nonce[12B] || CT || Tag[16B])          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

帧类型覆盖 `HANDSHAKE_INIT(0x01)`、`HANDSHAKE_RESP(0x02)`、`DATA(0x03)`、`RECEIPT(0x04)`、`PING(0x05)`、`PONG(0x06)`、`CLOSE(0x07)` 与 `ERROR(0x08)`。其中 `DATA` 帧携带的 `SeqNum` 在发送端严格递增，接收端强制检验 `seq_num > last_recv_seq` 并将其纳入 GCM 的 AAD 中，从协议层根除重放攻击与帧篡改。

#### （2）链上公钥锚定的 1-RTT 握手流程
1. 客户端生成临时 `X25519` 公私钥，构造包含 `session_id`、客户端公钥、临时公钥与时间戳的 `HANDSHAKE_INIT` 并附带 `Ed25519` 签名发送给节点。
2. 服务端节点验证客户端签名合法性，并查询区块链 `SessionEscrowContract` 确认该 `session_id` 对应押金处于 `OPEN` 状态。
3. 服务端生成临时 `X25519` 公私钥，计算共享密钥与双向 `AES-256-GCM` 会话密钥，对完整握手抄本签名后回复 `HANDSHAKE_RESP`。
4. **防中间人攻击（MITM）关键检验**：客户端直接用**区块链账本中该节点质押注册的 `Ed25519` 公钥**验签 `HANDSHAKE_RESP`。若链路中存在中间人劫持并替换临时 `X25519` 公钥，因攻击者无法伪造对应链上公钥的签名，握手将被客户端立即中止。

### 2.4 双层洋葱隐私路由（2-Hop Onion）与 QoS 智能选路

#### （1）抽象字节通道嵌套实现真双层洋葱加密
为使单跳与双跳路由共享同一套严谨的密码学握手与微支付逻辑，我们设计了统一的 `AsyncByteChannel` 抽象接口：
- **1-Hop 高速模式**：客户端直接在原始 TCP 通道（`TCPByteChannel`）上与 `ExitNode` 握手并加密传输，延迟最低。
- **2-Hop 双层洋葱模式**：
  1. 客户端先在原始 TCP 上与 `RelayNode` 完成握手建立外层加密跳 `Hop-1`（会话密钥 $K_1$，托管会话 `Escrow_1`），并发送加密指令 `CONNECT(exit_host, exit_port, mode="relay")`；
  2. 将 `Hop-1` 本身包装为 `AsyncByteChannel`，直接在 `Hop-1` 加密流内部与 `ExitNode` 执行完整的 `X25519 + Ed25519` 端到端握手建立内层加密跳 `Hop-2`（会话密钥 $K_2$，托管会话 `Escrow_2`），并发送加密指令 `CONNECT(target_host, target_port, mode="exit")`；
  3. 数据流在客户端与中继之间呈现双重加密形态 $\text{Enc}_{K_1}(\text{Enc}_{K_2}(\text{AppData}))$。由此实现了严格的**角色隐私隔离**：**Relay 节点**知道客户端地址但完全无法解密明文、亦不知道最终目标服务；**Exit 节点**解密后访问目标服务，但只看到 Relay 节点的 IP，完全不知道客户端真实来源。
  4. 会话关闭时采用**由内向外的确定性 Close-ACK 结算协议**：内层 `Hop-2` 先送出最终凭证并等待 `ExitNode` 完成上链结算回复 `CLOSE-ACK` 后，外层 `Hop-1` 再送出最终凭证等待 `RelayNode` 结算完毕，彻底杜绝多跳延迟下的结算竞态。

#### （2）QoS 感知智能选路算法与自动故障切换
客户端从区块链获取所有活跃节点后，并发发送 `PING` 帧测量实测往返时延 $\text{RTT}$，结合链上信誉分 $R$ 和带宽单价 $P$，通过归一化多目标效用函数自动选出最优节点序列：
$$U(v) = 0.45 \cdot \frac{R_v}{100} + 0.35 \cdot \left(1 - \frac{\text{RTT}_v}{\max_u \text{RTT}_u}\right) + 0.20 \cdot \left(1 - \frac{P_v}{\max_u P_u}\right)$$

当运行中主节点突发宕机（连接被拒绝或读帧超时），客户端的 `auto_failover` 状态机立即捕获异常：向区块链提交 `REPORT_QOS(success=False)` 扣减故障节点信誉并罚没质押金，随后将其加入本次排除列表，从剩余活跃节点中重选最优路由并自动重试请求。

#### （3）防白嫖欠费熔断与信用反压流控
为了防止恶意客户端建立隧道后拒绝发送签名流量凭证（白嫖带宽），服务端节点实时统计已转发字节数 `session_bytes` 与已验证凭证覆盖字节数 `paid_bytes`。考虑到高吞吐突发下载时服务端发包速度可能超过客户端回传凭证的 1 RTT（带宽时延积 BDP 效应），我们在服务端引入了**基于信用的反压等待机制（Credit-based Backpressure）**：
- 当下行未结算流量触及宽限窗口 `grace_window_bytes` 时，下行转发协程暂停发包并等待最长 `0.35 s` 接收在途的合法 `FRAME_RECEIPT`（同时保持上行读帧协程永不自阻塞，避免双协程死锁）；
- 若合法客户端凭证及时到达则立即恢复全速转发；若恶意白嫖客户端超时仍未发送有效凭证，节点立刻下发 `FRAME_ERROR(PAYMENT_REQUIRED)` 并强行熔断隧道。

---

## 三、 系统实现与交互式可视化演示平台

项目基于专用 Conda 环境 `dvpn`（Python 3.11 + `cryptography` + `numpy` + `matplotlib` + `pytest`）构建，支持单机零驱动一键启动完整实验拓扑。

### 3.1 核心工程模块清单

| 目录/文件 | 核心功能说明 |
| :--- | :--- |
| `dvpn/blockchain/models.py` | `Ed25519` 身份、`Transaction`、`Block`（Merkle Root）、`NodeRecord`、`SessionEscrow`、`BandwidthReceipt` |
| `dvpn/blockchain/chain.py` | 线程安全 PoA 区块链账本引擎、Nonce 校验、事件总线与全链完整性校验 `verify_chain()` |
| `dvpn/blockchain/contracts.py` | 节点质押注册合约、押金托管与微支付结算合约、QoS 信誉罚没合约 |
| `dvpn/net/crypto.py` & `protocol.py` | `X25519` 临时密钥交换、`HKDF-SHA256`、`AES-256-GCM` 防重放加密器与 24B 二进制帧协议 |
| `dvpn/net/node.py` & `client.py` | 异构 dVPN 服务/中继节点、QoS 智能选路客户端、2-Hop 洋葱嵌套通道、信用反压流控与本地 HTTP 代理网关 |
| `dvpn/net/target_server.py` | 合规本地内网靶机服务（提供 `/echo`、`/download`、`/upload` 吞吐与完整性校验接口） |
| `dvpn/dashboard/` & `run_demo.py` | 一键启动 4 异构节点虚拟集群及 Web 实时可视化控制台（拓扑动画、密文抓包透视窗、区块链浏览器与故障注入面板） |
| `tests/` & `benchmarks/evaluate.py` | 9 项自动化单测/集成测试套件与 4 维度网络性能评测绘图脚本 |

### 3.2 自动化测试验证结果

在专用环境 `dvpn` 中执行 `pytest -v`，全部 **9 项单元测试与端到端集成测试** 均在 **1.98 秒** 内全部通过，覆盖所有核心安全与网络功能：

| 测试用例 | 验证目标 | 执行结果 |
| :--- | :--- | :--- |
| `test_staking_sybil_resistance_and_discovery` | 低于 50 Token 质押拒绝注册（防女巫）+ 链上发现 + 链完整性校验 | **PASSED** |
| `test_offchain_micropayment_receipt_settlement_and_forgery_rejection` | 伪造签名凭证拒绝、非指定节点冒领拒绝、正常结算精准扣费退余 | **PASSED** |
| `test_x25519_ecdh_and_aes_gcm_bidirectional` | X25519 共享密钥一致性、AES-GCM 密文防窥探、重放攻击拦截、密文篡改拦截 | **PASSED** |
| `test_frame_encode_and_json_roundtrip` | 24 字节自定义线协议二进制编码与反序列化 | **PASSED** |
| `test_e2e_single_hop_and_two_hop_onion_and_settlement` | 1-Hop/2-Hop 端到端加密传输 + 128 KB 大流多凭证信用流控 + 链上自动结算 | **PASSED** |
| `test_e2e_anti_freeloader_payment_enforcement` | 恶意客户端拒发微支付凭证触发 `PAYMENT_REQUIRED` 欠费熔断 | **PASSED** |
| `test_e2e_automatic_failover_and_reputation_slashing` | 主节点突发宕机自动重路由恢复 + 故障节点信誉与质押金自动罚没 | **PASSED** |
| `test_e2e_local_http_proxy` | 标准 HTTP 客户端经由本地 dVPN 代理网关加密访问内网靶机 | **PASSED** |
| `test_e2e_dashboard_http_api` | Web 可视化控制台静态页面与 2-Hop REST API 交互验证 | **PASSED** |

---

## 四、 系统评估（Evaluation）

为定量评估本去中心化 VPN 原型系统的网络传输性能、区块链扩展性与容错鲁棒性，我们编写了自动化评估脚本 `benchmarks/evaluate.py`，在本地回环零人为延迟拓扑（3 个 dVPN 服务节点 + 1 个靶机 + 1 个客户端）下执行了四组对比实验（原始结果记录于 `docs/figures/benchmark_results.json`）。

### 4.1 有效吞吐量对比（Direct vs. 1-Hop vs. 2-Hop 洋葱）

测试载荷从 `64 KB` 递增至 `2048 KB`，每种模式取 3 次传输均值，实测有效吞吐量如下表与图 1 所示：

| 测试载荷大小 | Direct 无加密直连 (Mbps) | 1-Hop dVPN 加密隧道 (Mbps) | 2-Hop 双层洋葱 dVPN (Mbps) | 2-Hop / 1-Hop 吞吐留存比 |
| :---: | :---: | :---: | :---: | :---: |
| 64 KB | 284.74 | 175.82 | 102.75 | 58.4% |
| 256 KB | 285.48 | **232.26** | 111.55 | 48.0% |
| 512 KB | 1057.23 | 224.54 | **119.84** | 53.4% |
| 1024 KB | 1031.78 | 215.82 | 113.62 | 52.6% |
| 2048 KB | 475.60 | 146.74 | 79.13 | 53.9% |

![图 1：吞吐量对比](figures/fig1_throughput_comparison.png)

**结果分析**：
1. **单跳 dVPN 高效可用**：在 256 KB ~ 1024 KB 常规数据块下，基于 Python `asyncio` 与 `cryptography`（底层调用 OpenSSL AES-NI 硬件加速）的 1-Hop 加密隧道可稳定维持 **215 ~ 232 Mbps** 的有效吞吐，完全满足日常高清视频流与大文件内网传输需求。
2. **双层洋葱隐私与性能的定量权衡**：2-Hop 模式因数据包需经历“客户端双层加解密 + Relay 节点加解密中转 + Exit 节点加解密转发”共两次完整加解密及双倍进程间 socket 拷贝，吞吐量约为 1-Hop 模式的 **48% ~ 58%**（峰值 **119.84 Mbps**），清晰体现了计算机网络中“强隐私保护（多跳洋葱）与传输吞吐量之间的经典权衡（Trade-off）”。这也论证了本系统支持用户按需动态切换 1-Hop/2-Hop 模式的工程合理性。

### 4.2 端到端连接建立与转发时延分解

针对 `4 KB` 小报文 HTTP 请求重复 10 次测量各阶段平均耗时，对比结果如图 2 与下表所示：

| 通信模式 | 区块链发现 + RTT 探测 (ms) | 链上押金锁定 `OpenEscrow` (ms) | `X25519 + Ed25519` 握手 (ms) | 加密数据转发 (ms) | 端到端总耗时 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Direct 无加密直连** | 0.00 | 0.00 | 0.00 | 3.423 | **3.423** |
| **1-Hop dVPN** | 5.826 | 0.605 | 3.609 | 1.726 | **11.766** |
| **2-Hop 洋葱 dVPN** | 6.894 | 0.977 | 8.443 | 2.773 | **19.087** |

![图 2：时延分解](figures/fig2_latency_breakdown.png)

**结果分析**：
1. 1-Hop dVPN 的完整冷启动请求仅耗时 **11.77 ms**，2-Hop 双层洋葱冷启动请求仅耗时 **19.09 ms**。
2. 从占比结构可见，增量时延主要来自**一次性建连阶段**（并发节点探测 5.8~6.9 ms 与非对称密码学握手 3.6~8.4 ms），而真正进入数据平面后的 4 KB 加密数据转发耗时仅 **1.73 ms**（1-Hop）与 **2.77 ms**（2-Hop）。在实际长连接 VPN 会话中，一次性握手开销将被成千上万个后续数据包完全摊薄。

### 4.3 链下微支付状态通道扩展性评估

对比“每转发 1 个 32 KB 数据帧即发起 1 笔链上计费交易”的朴素方案与本文“链上押金 + 链下签名流量凭证 + 最终单笔结算”的状态通道方案（实测单笔签名链上交易提交耗时 `0.343 ms`）：

| 单会话累计传输流量 (MB) | 朴素逐帧上链交易笔数 | 状态通道上链交易笔数 | 链上交易开销降幅 |
| :---: | :---: | :---: | :---: |
| 1 MB | 32 | **2** | 93.75% |
| 5 MB | 160 | **2** | 98.75% |
| 10 MB | 320 | **2** | 99.38% |
| 20 MB | 640 | **2** | 99.69% |
| 50 MB | 1,600 | **2** | **99.875%** |

![图 3：链下状态通道扩展性对比](figures/fig3_state_channel_scaling.png)

**结果分析**：朴素逐包上链方案的区块链交易量随流量呈 $O(N)$ 线性爆炸（在真实公链上将导致极高的 Gas 费用与网络阻塞）；而本文采用的状态通道机制将链上交互次数锁定为常数 **$O(1)$（固定 2 笔：`OpenEscrow` + `SettleSession`）**，在 50 MB 传输场景下减少 **99.875%** 的链上交易负载，从根本上打通了区块链与高速计算机网络融合的扩展性瓶颈。

### 4.4 抗单点故障与自动重路由（Auto-Failover）鲁棒性评估

在连续 15 次加密 HTTP 请求序列中，前 5 次请求路由至最优主节点 `Node-A`；在第 6 次请求发起瞬间，对 `Node-A` 注入突发宕机故障（强制断开连接并拒收新请求），观测系统恢复曲线如图 4 所示：

![图 4：主节点突发宕机自动切换恢复曲线](figures/fig4_failover_resilience.png)

**结果分析**：
- 第 1~5 次请求稳定通过 `Node-A` 完成，端到端耗时在 `30.13 ~ 45.50 ms`。
- 第 6 次请求遭遇 `Node-A` 突发宕机，客户端自动捕获连接异常、向区块链提交 `REPORT_QOS` 罚没 `Node-A` 信誉与质押金、重新查询链上活跃节点并无缝切换至备用节点 `Node-B` 完成本次请求，**故障检测 + 链上罚没 + 自动重路由恢复总耗时仅为 `75.77 ms`**，对上层应用无报错中断。
- 第 7~15 次请求持续稳定运行在 `Node-B` 上，延迟迅速回落并稳定在 `44.45 ~ 46.70 ms`，充分验证了去中心化架构彻底消除单点故障（SPOF）的容错优势。

### 4.5 安全性威胁模型综合评估

| 潜在安全威胁 | 本系统的协议级与合约级防御机理 | 验证方式 |
| :--- | :--- | :--- |
| **中间人攻击（MITM）** | 握手阶段使用区块链注册的节点 `Ed25519` 公钥验签 `HANDSHAKE_RESP`，无中心 CA 劫持面 | 握手签名校验逻辑 |
| **流量窃听与篡改** | 全隧道 `AES-256-GCM` 认证加密 + `X25519` 临时密钥前向安全（PFS） | 抓包透视窗 + 篡改单测 |
| **数据包重放攻击** | 接收端强制校验单调递增 `SeqNum` 并将其绑定至 AEAD AAD | 重放拦截单测 |
| **节点合谋/单节点窥探** | 2-Hop 双层洋葱嵌套加密，中继节点不可见明文与目标，出口节点不可见客户端来源 | 2-Hop E2E 与抓包透视 |
| **女巫攻击（Sybil Attack）** | `NodeRegistryContract` 强制要求 $\ge 50\text{ Token}$ 质押门限，并辅以恶意掉线质押罚没 | 质押门限单测 |
| **客户端白嫖逃费** | 服务端实时流量计量 + 信用反压 + 超宽限窗口立即触发 `PAYMENT_REQUIRED` 熔断 | 防白嫖 E2E 测试 |
| **服务节点伪造账单超扣** | `SettleSession` 强制验证客户端 `Ed25519` 签名，且结算上限受 `Escrow` 押金严格约束 | 伪造凭证拒绝单测 |

---

## 五、 总结与未来展望

### 5.1 项目总结
本项目严格围绕《计算机网络》期末选题要求，完成了从理论调研、架构设计、密码学与区块链底层协议编码、可视化控制台开发到多维度量化网络评估的完整闭环。核心贡献包括：
1. 系统梳理并对比了 Sentinel、Mysterium、Orchid、Nym 等主流 dVPN 架构，明确了“控制面与数据面解耦 + 链下微支付状态通道”的核心范式；
2. 设计并实现了集成质押防女巫、链下签名微支付结算与 QoS 信誉罚没的区块链控制平面；
3. 独立实现了基于 `X25519 + Ed25519 + AES-256-GCM` 的 24 字节自定义隧道协议、1-Hop/2-Hop 真双层洋葱嵌套转发、信用反压流控与毫秒级自动故障切换；
4. 构建了交互式 Web 可视化监控平台与自动化基准测试套件，用详实数据验证了系统的吞吐、时延、扩展性与容错表现。

### 5.2 局限性与未来改进方向
1. **L3 虚拟网卡接入**：当前数据平面通过本地 HTTP 代理网关与流式 API 接入（跨平台零驱动门槛），后续可扩展结合 Linux `TUN` 或 Windows `Wintun` 驱动实现操作系统级 L3 IP 数据包全局隧道转发；
2. **多节点 P2P 共识网络与 EVM 链上部署**：后续可将本地 PoA 账本替换为基于 libp2p 的多节点共识或将三大合约改写为 Solidity 部署至以太坊测试网（Sepolia / Polygon Amoy）；
3. **NAT 穿透与 UDP/QUIC 传输优化**：引入 STUN/TURN/ICE 打洞机制支持家用宽带 NAT 后节点加入，并将底层传输从 TCP 迁移至 UDP/QUIC 以消除 TCP-over-TCP 队头阻塞（Head-of-Line Blocking）问题。

---

## 六、 小组分工说明（参考模板）

| 成员 | 负责核心模块 | 贡献占比 |
| :--- | :--- | :---: |
| **成员 A（填写姓名/学号）** | 主流 dVPN 方案调研、区块链账本与节点注册/微支付/信誉智能合约实现、答辩背景与控制面讲解 | 33.3% |
| **成员 B（填写姓名/学号）** | `X25519/AES-256-GCM` 加密协议、24B 帧协议、1-Hop/2-Hop 双层洋葱转发与自动故障切换实现 | 33.3% |
| **成员 C（填写姓名/学号）** | Web 实时监控控制台、9 项自动化测试、4 维度网络性能评测绘图、实验报告与 PPT 统稿及 Demo 演示 | 33.3% |

---

## 参考文献

1. J. A. Donenfeld, *"WireGuard: Next Generation Kernel Network Tunnel,"* in Proc. Network and Distributed System Security Symposium (NDSS), 2017.
2. Sentinel Foundation, *"Sentinel dVPN Whitepaper: Decentralized Peer-to-Peer Bandwidth Marketplace on Cosmos,"* 2023.
3. Mysterium Network, *"Mysterium Network Whitepaper & Hermes Micropayment State Channels,"* 2022.
4. S. Waterhouse et al., *"Orchid: A Decentralized Network Routing Market with Probabilistic Nanopayments,"* Orchid Labs, 2019.
5. C. Diaz, H. Halpin, and A. Kiayias, *"The Nym Network: The Next Generation of Privacy Infrastructure,"* Nym Technologies, 2021.
6. J. F. Kurose and K. W. Ross, *Computer Networking: A Top-Down Approach (8th Edition)*, Pearson, 2021.
