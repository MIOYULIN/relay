# relay 协议

通用端到端加密中继的线协议。服务端 `relayd` 只存储/转发密文信封，永不解密；
客户端必须使用端到端加密（官方库 `librelay` 强制实现，见「加密」一节）。
所有接口为 HTTP + JSON，WebSocket 用于实时推送。

## 基本约定

- 命名空间：每个应用用 `app_id` 隔离。不同 `app_id` 的设备、配对、消息、
  主题互不可见，也不能互相投递。
- 鉴权：注册返回 bearer token，后续请求带 `Authorization: Bearer <token>`。
  服务端只存 token 的 SHA-256 哈希，比较用常量时间。token 只在注册响应中
  返回一次，丢失只能重新注册新设备。
- 错误格式统一为 `{"error":{"code":"...","message":"..."}}`。
- 明文拒绝：消息请求中出现明文字段（如 `payload`/`plaintext`/`text`）即
  返回 400。服务端没有明文模式。

## 接口

### 健康与版本（无需鉴权）

| 接口 | 说明 |
| --- | --- |
| `GET /healthz` | 存活检查，不查 DB，返回 `{"status":"ok"}` |
| `GET /readyz` | 就绪检查，DB 可用才 200 |
| `GET /version` | 返回 `{"name":"relayd","version":"1.0.0"}` |

### 设备与配对

| 接口 | 说明 |
| --- | --- |
| `POST /v1/devices` | 注册。请求 `{app_id, name, public_key}`，`public_key` 为 base64 的 32 字节 X25519 公钥。201 返回 `{device_id, token, app_id, name, group_id}` |
| `GET /v1/devices/me` | 当前设备信息（Bearer 鉴权） |
| `GET /v1/peers` | 同 app、同配对组的其他设备（含各自 `public_key`） |
| `POST /v1/pairing-codes` | 创建配对码，返回 `{code, expires_at}`。6 位数字、10 分钟过期、一次性 |
| `POST /v1/pairing-codes/{code}/redeem` | 兑换配对码，兑换者与创建者进入同一配对组。失败尝试计数，≥5 次作废，防爆破 |

### 消息

| 接口 | 说明 |
| --- | --- |
| `POST /v1/messages` | 发送。三种路由三选一：`to_device_id` 点对点、`broadcast:true` 组播、`topic` 主题。点对点与组播可用单 `envelope` 或 `envelopes` 数组（逐接收者封装）；主题必须用 `envelopes` 数组逐订阅者封装。响应 `{queued:N, message_ids:[...]}`，每接收者一行离线队列 |
| `GET /v1/messages?since=0&limit=100` | 拉取发给我的消息（升序），返回消息列表与 `next_cursor`；过期消息不返回。断线后用游标补拉 |
| `POST /v1/messages/{id}/ack` | 删除我的该条消息，幂等 |

路由校验：点对点接收者必须同 app 同组；组播发给组内其他设备；主题发给
同 app 的订阅者（不含发送者）。服务端校验信封结构完整性（必填字段、
base64 合法、大小上限），不解释密文。

### 主题订阅

| 接口 | 说明 |
| --- | --- |
| `POST /v1/subscriptions` | 订阅 `{topic}` |
| `POST /v1/subscriptions/unsubscribe` | 退订 `{topic}` |
| `GET /v1/subscriptions` | 我的订阅列表 |

### WebSocket

`GET /v1/ws` 升级（`Authorization: Bearer <token>` 或 `?token=<token>`）。
新消息到达时推送 `{"type":"message","message":{...}}`；处理 ping/close 与
掩码帧。WebSocket 只是实时通知，断线期间的消息靠 `GET /v1/messages`
游标补拉，ack 后才从队列删除。

## 加密

官方客户端库 `librelay`（`include/relay.h`）强制以下方案，全部用 OpenSSL EVP
实现，不自创算法：

- **密钥协商**：X25519。私钥只存客户端本地文件（权限强制 0600），公钥
  注册到服务端，peers 接口下发同组设备公钥。
- **密钥派生**：HKDF-SHA256 从共享秘密派生会话密钥。
- **对称加密**：ChaCha20-Poly1305 AEAD。选它是因为无硬件 AES 时性能恒定、
  nonce 误用容忍度相对好、OpenSSL EVP 支持成熟。
- **信封格式**：

```json
{
  "v": 1,
  "sender": "<device_id>",
  "nonce": "<base64 12 字节随机>",
  "ciphertext": "<base64，含 Poly1305 tag>",
  "ts": 1735689600,
  "msg_id": "<base64 16 字节随机>"
}
```

- **AAD 绑定**：`app_id|sender|recipient|topic|ts|msg_id`（topic 可空），
  防篡改与跨应用/跨接收者串话；任一字段被改，解密即失败。
- **防重放**：接收端校验 `ts` 在 ±300 秒窗口内，`msg_id` 本地去重缓存
  （进程内实现，重启后靠时间窗口兜底）。
- **组播/主题**：对每个接收者分别用其公钥封装，逐个 seal 后以
  `envelopes` 数组提交，服务端仍只见密文。

`librelay` C API 覆盖：密钥生成/保存/加载、注册、配对创建/兑换、peers、
seal/open、发送（字节/文本，三种路由）、拉取（回调 + 自动 ack）、订阅/退订。
完整示例见 `examples/relay-client.c`。

已知限制：`librelay` 仅支持 `http://`（`https://` 报不支持、不降级），
生产环境经可信反向代理/隧道终止 TLS；token 未持久化，由应用层保存。

## 错误码

| HTTP | code | 含义 |
| --- | --- | --- |
| 400 | `bad_request` | 参数错误、信封结构不合法、出现明文字段、配对码无效/过期/已用 |
| 401 | `unauthorized` | 缺失或无效 token |
| 404 | `not_found` | 资源不存在（或不在同一 app/组内，不泄露存在性） |
| 405 | `method_not_allowed` | 方法不允许 |
| 408 | `request_timeout` | 请求超时 |
| 413 | `too_large` | 消息或请求体超过大小上限 |
| 429 | `rate_limited` | 触发 IP/token 限流 |
| 500 | `internal_error` | 服务端内部错误 |
| 503 | `unavailable` | 服务不可用（如 DB 不可用） |

## 威胁模型

服务端被完全攻破（拿到数据库与进程内存）时：

**攻击者能看到的（元数据）**

- `app_id`、设备名、设备公钥、配对关系（谁与谁同组）
- 消息的路由元数据：发送者、接收者、主题、大小、时间
- token 的 SHA-256 哈希（无法反推 token 本身）
- 订阅关系

**攻击者看不到的**

- 任何设备私钥（只存客户端本地 0600 文件）
- 消息明文与会话密钥（X25519 协商 + ChaCha20-Poly1305，服务端从不接触）
- 未来消息内容：即使拿到全部历史密文，没有接收者私钥也无法解密

**不在保护范围内**

- 元数据分析（通信关系、频率、大小）——如需隐藏需另行做流量混淆
- 客户端设备本身被攻破、私钥文件泄露
- 恶意注册刷量：靠限流与部署层访问控制缓解，服务端无账号系统
- 传输层窃听：`relayd` 只提供 HTTP，公网部署必须经 HTTPS 反向代理，
  否则 token 与元数据在传输中可见（消息明文仍受端到端加密保护）
