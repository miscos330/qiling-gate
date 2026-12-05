# QilingGate（器灵开源授权网关）

> 轻量、现代、可自托管的开源软件授权与 Ed25519 签名验证平台。  
> **Apache-2.0** · **.NET 8** · **SQLite（零配置默认）/ PostgreSQL 17（生产）** · **内置 Ed25519 + 可选 Vault Transit**

[English README](./README.md) · [Protocol v2 协议规范](./docs/protocol-v2.md) · [安全模型与 18 项架构修复](./docs/security-and-fixes.md)

## 核心特性

- **极简架构（4 个核心项目 + 单二进制部署）**：内置 Public Protocol v2 API、Admin API、OpenAPI 3.1（`/openapi/v1.json`）与亮/暗双色 Web 管理控制台；默认 SQLite WAL 开箱即用，一行环境变量切 PostgreSQL 17。
- **内置 Ed25519 签名与零停机轮换**：密钥库使用 `QILING_PEPPER` 派生的 HKDF 密钥做 AES-256-GCM 静态加密；可选对接 HashiCorp Vault Transit，全链路异步 + TTL 正向缓存 + 有界未知 `kid` 负向缓存（防伪造 `kid` 打爆上游）。
- **真实设备密钥 PoP（Proof-of-Possession）**：每次激活、续期、释放、签发下载令牌、封装内容密钥与离线许可签出，均需客户端使用 Ed25519 设备私钥对服务端一次性挑战（带 `server_unix` 时钟锚点与长度前缀规范化编码）签名。
- **彻底解决历史高并发与稳定性痛点**：
  - 签名与数据库锁解耦，**绝不对 `products` 表加 `FOR UPDATE` 排他锁**。
  - 并发席位统计严格过滤 `expires_at_unix > now`，客户端崩溃/断电自动回收席位。
  - 两阶段原子续期（先校验 → 锁外签名 → CAS 原子切换），签名失败不污染数据库，且提供 15 秒同设备幂等重试窗口，不再因网络丢包误判重放踢爆全员。
  - **单设备解绑不自增 `session_epoch`**，同卡密其他在线设备不受影响。
  - 所有租约派生动作（下载 Grant / 内容密钥信封 / 离线许可）实时回查数据库吊销状态与 `session_epoch`。
  - 管理端 `Step-Up` 二次验证有效期强制限制在 `1–30` 分钟（默认 `10` 分钟）；CSRF Token 仅驻留前端内存（严禁写入 `localStorage`）；非法 Cookie 仅做只读查询，零写库。
- **通用 Webhook 支付/发卡集成**：剥离所有特定商城耦合，通过 HMAC-SHA256 签名的 `POST /v2/hooks/provision` 即可对接 Stripe、Paddle、自建发卡站或机器人。
- **防篡改 SHA-256 审计链**：所有字段先归一化再计算长度前缀哈希并原样落库，控制台一键校验全链完整性。

## 快速启动

### 本地运行（.NET 8+ SDK）

```powershell
$env:QILING_PEPPER = "utf8:replace-with-at-least-16-chars-dev-secret"
$env:QILING_ADMIN_USER = "admin"
$env:QILING_ADMIN_PASSWORD = "change-me-strong-pass"
dotnet run --project server/QilingGate.Server/QilingGate.Server.csproj
# 浏览器打开 http://127.0.0.1:8080/
```

### Docker Compose

```bash
cp deploy/.env.example deploy/.env
docker compose -f deploy/docker-compose.yml up -d --build
# 启用 PostgreSQL 17：
docker compose -f deploy/docker-compose.yml --profile postgres up -d
```

### 运行测试

```bash
dotnet test QilingGate.sln -c Release
```

## 开源协议

基于 [Apache License 2.0](./LICENSE) 发布。
