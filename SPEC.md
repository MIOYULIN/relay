# relay — 通用端到端加密中继（新项目，C11）

全新项目，与任何既有代码无关。服务端 `relayd` 只存储/转发密文信封，永不解密；
客户端库 `librelay` 强制端到端加密。生产级标准。

## 架构
- C11，单二进制 relayd；poll 事件循环单线程非阻塞 IO（禁止一连接一线程）。
- 依赖仅 sqlite3 + OpenSSL libcrypto。Makefile: make / make test / make asan / make install。
- 编译 -Wall -Wextra -Werror -O2；ASan/UBSan 构建可跑测试。
- 配置环境变量：PORT(3000) BIND_ADDR(0.0.0.0) DATABASE_PATH(relay.sqlite)
  MESSAGE_TTL_DAYS(7) MAX_MESSAGE_BYTES(4194304) RATE_LIMIT_PER_MINUTE(600)
  LOG_LEVEL(info) MAX_CONNECTIONS(1024) REQUEST_TIMEOUT_SECONDS(30)
  启动时校验配置，非法值报错退出；结构化日志到 stderr（时间 级别 事件 键值）。
- SIGTERM/SIGINT 优雅停机；SQLite WAL；每小时清理过期消息/配对码。
- 连接/请求超时、header 与 body 大小限制、IP 与 token 两级限流（429）。
- 统一 JSON 响应；错误格式 {"error":{"code":"...","message":"..."}}。

## 数据模型（SQLite）
devices(id, app_id, name, public_key_b64, token_hash, group_id, created_at)
pairing_codes(code, app_id, device_id, expires_at, attempts, used)
messages(id 自增, app_id, sender_id, recipient_id, topic, envelope_json, created_at, expires_at)
subscriptions(device_id, topic) 主键(device_id,topic)
token 只存 SHA-256 哈希；比较用常量时间。配对码 6 位数字、10 分钟过期、一次性、
尝试失败计数，>=5 次作废。

## HTTP API（REST，JSON）
- GET /healthz -> {"status":"ok"}（不查 DB）
- GET /readyz -> DB 可用才 200
- GET /version -> {"name":"relayd","version":"1.0.0"}
- POST /v1/devices {app_id,name,public_key} -> 201 {device_id,token,app_id,name,group_id}
  app_id/name/public_key 必填校验（public_key 为 base64 的 32 字节 X25519 公钥）；
  app 命名空间隔离：不同 app 的设备/配对/消息/主题互不可见。
- GET /v1/devices/me（Bearer 鉴权）
- GET /v1/peers -> 同 app 同 group 其他设备（含 public_key）
- POST /v1/pairing-codes -> {code,expires_at}
- POST /v1/pairing-codes/{code}/redeem -> 兑换后与创建者同 group
- POST /v1/messages {to_device_id?|topic?|broadcast:true, envelope:{...}}
  三种路由三选一；envelope 必须是加密信封对象（见下），服务端校验结构完整性
  （v/nonce/ciphertext 必填且 base64 合法、大小上限），拒绝任何明文字段
  （如 payload/plaintext/text 字段出现即 400）。点对点校验接收者在同 app 同 group；
  组播发给组内其他设备；主题发给同 app 订阅者（不含发送者）。
  每接收者一行离线队列。响应 {queued:N, message_ids:[...]}。
- GET /v1/messages?since=0&limit=100 -> 发给我的消息升序 + next_cursor；过期不返回。
- POST /v1/messages/{id}/ack -> 删除我的该消息（幂等）。
- POST /v1/subscriptions {topic} / POST /v1/subscriptions/unsubscribe {topic}
  / GET /v1/subscriptions
- GET /v1/ws WebSocket 升级（Authorization: Bearer 或 ?token=）；
  新消息到达时推送 {"type":"message","message":{...}}；处理 ping/close/掩码帧。
未授权 401，参数错误 400，不存在 404，限流 429，过大 413，方法不允许 405。

## 加密（librelay 强制，OpenSSL EVP，不自创算法）
- X25519 密钥协商 + HKDF-SHA256 派生会话密钥 + ChaCha20-Poly1305 AEAD。
  选 ChaCha20-Poly1305 理由：无硬件 AES 时性能恒定、nonce 误用容忍度相对好、
  OpenSSL EVP 支持成熟。
- 私钥只存客户端本地文件（0600），公钥注册服务端。密钥文件格式自定并文档化。
- 信封：{"v":1,"sender":"<device_id>","nonce":"<b64 12B>","ciphertext":"<b64 含 tag>",
  "ts":<unix秒>,"msg_id":"<b64 16B 随机>"}
- AAD = app_id|sender|recipient|topic|ts|msg_id（topic 可空），绑定防篡改/串话。
- 防重放：接收端校验 ts 在 ±300 秒窗口、msg_id 本地去重缓存（库内实现）。
- 组播/主题：对每个接收者分别用其公钥封装（客户端逐个 seal），服务端仍只见密文；
  主题消息同样逐接收者封装，envelope 内不含明文。
  注：服务端组播/主题路由产生多行队列，但每行 envelope 由发送端针对该接收者加密——
  因此 POST /v1/messages 支持 envelopes 数组形式：
  {"topic":"x","envelopes":[{"to":"<device_id>","envelope":{...}},...]}
  以及 broadcast 同理；点对点可用单 envelope 形式。服务端校验每个 to 合法。
- librelay C API：密钥生成/保存/加载、注册、配对、peers、seal/open、
  send/pull/ack、subscribe、ws 监听（可简化为回调或轮询，文档说明）。
  内部最小 HTTP 客户端（支持 http://；https 建议反代终止，库文档说明限制，
  或用 OpenSSL SSL 实现 https——能做则做，做不到明确文档化）。
- 示例客户端 examples/relay-client.c 必须用 librelay，演示
  注册→配对→加密发送→拉取解密全链路（两个身份自测模式或子命令模式）。

## 测试
- tests/integration.py（Python 标准库）：起 relayd 临时端口/库，覆盖
  注册、鉴权拒绝、配对（含错误码限次）、peers、点对点、组播、主题订阅发布、
  app 隔离、离线补拉 since、ack、明文字段拒绝、过大拒绝、限流（可调小配置测）、
  WebSocket 推送、畸形 HTTP/JSON 输入不崩溃、healthz/readyz/version。
- C 单元测试 tests/test_crypto.c：seal/open 往返、篡改 AAD/密文失败、重放拒绝、
  过期 ts 拒绝、密钥文件权限 0600。
- make test 跑全部；make asan 以 ASan/UBSan 构建并跑测试。

## 部署与文档
- Dockerfile 多阶段（builder 装 gcc/libsqlite3-dev/libssl-dev，最终 debian slim
  非 root 用户，只带二进制与运行时库），compose.yaml，deploy/relayd.service（systemd 加固）。
- README：定位、快速开始、五种部署（GHCR 镜像/Compose/Docker 源码/make+systemd/
  直接运行）、Caddy/Nginx HTTPS 反代、生产部署清单（HTTPS、备份 SQLite、
  监控 healthz/readyz、日志、升级回滚、限流与容量）。
- docs/protocol.md：全部接口、信封格式、加密方案与理由、错误码表、威胁模型
  （服务端被攻破可见：app_id、设备名、公钥、配对关系、消息大小/时间/路由元数据；
  不可见：私钥、明文、会话密钥；token 只存哈希）。
- .github/workflows/ci.yml：构建 + make test + ASan/UBSan 测试 + cppcheck（能跑就跑，
  不可用则跳过不阻断）+ Docker 镜像推 GHCR ghcr.io/mioyulin/relay:latest
  （push main 与 workflow_dispatch 触发，packages: write）。
- LICENSE MIT。.gitignore 忽略二进制/数据库/target。
