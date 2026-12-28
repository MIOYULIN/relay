# 接入指南

本文说明如何把你的应用接入 `relay` 中继：先讲概念，再给 C 客户端库的完整
最小示例，最后给非 C 语言走 HTTP API 时必须实现的加密信封细节。接口清单、
错误码与威胁模型见 [protocol.md](protocol.md)，部署见
[README](../README.md)。

## 概念

| 概念 | 说明 |
| --- | --- |
| `app_id` | 应用命名空间。你的应用选一个固定字符串（如 `my-chat`），所有设备注册时都带它。不同 `app_id` 的设备、配对、消息、主题互不可见 |
| 设备（device） | 一个客户端实例。注册时生成 `device_id` 和 bearer token，并把自己的 X25519 公钥交给服务端 |
| 配对组（group） | 通过配对码加入同一组的设备互为 peers，才能互发消息、看到彼此公钥 |
| 主题（topic） | 字符串频道，如 `demo/updates`。订阅后可收到发往该主题的消息 |
| 信封（envelope） | 加密后的消息。服务端只存信封，永远看不到明文 |

接入流程固定四步：**注册 → 配对 → 发送 → 拉取/ack**。

## 方式一：C 客户端库 librelay（推荐）

`librelay` 已实现全部加密与协议细节，应用只需调用 `include/relay.h` 的 API。

### 构建与链接

```bash
git clone https://github.com/MIOYULIN/relay.git
cd relay
make            # 产出 relayd、librelay.a、examples/relay-client
```

你的程序这样编译链接（依赖 OpenSSL libcrypto）：

```bash
cc -std=c11 -Irelay/include your_app.c relay/librelay.a -lcrypto -o your_app
```

### 最小示例：两台设备互发消息

下面是一个完整程序，同一份代码以不同参数扮演 Alice 和 Bob：
Alice 注册后生成配对码并等待，Bob 用配对码加入；随后 Alice 给 Bob
发一条加密文本，Bob 拉取解密。

```c
#include <relay.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int on_message(int64_t id, const char *sender, const char *topic,
                      const unsigned char *data, size_t len, void *ctx) {
    (void)id; (void)topic; (void)ctx;
    printf("收到来自 %s 的消息：%.*s\n", sender, (int)len, data);
    return 0; /* 返回 0 表示接受，库会自动 ack */
}

#define CHECK(call) do { int rc = (call); if (rc) { \
    fprintf(stderr, "%s 失败：%s（%d）\n", #call, err, rc); return 1; } } while (0)

int main(int argc, char **argv) {
    /* 用法：./app alice|bob [配对码] */
    const char *url = "http://127.0.0.1:3000";   /* 你的中继地址 */
    const char *app = "my-chat";                  /* 你的 app_id */
    int is_alice = argc > 1 && !strcmp(argv[1], "alice");
    char key_path[64];
    snprintf(key_path, sizeof key_path, "/tmp/%s.key", is_alice ? "alice" : "bob");

    relay_client *client = NULL;
    relay_error err;
    /* 创建客户端：私钥不存在则生成并以 0600 保存，存在则加载 */
    CHECK(relay_client_create(url, app, is_alice ? "Alice" : "Bob",
                              key_path, &client, err));
    /* 注册设备：拿到 device_id 与 token（token 不持久化，见注意事项） */
    CHECK(relay_register(client, err));
    printf("已注册，device_id=%s\n", relay_device_id(client));

    if (is_alice) {
        char code[7];
        CHECK(relay_pair_create(client, code, err));
        printf("配对码：%s（10 分钟内有效，把它给 Bob）\n", code);
        puts("等 Bob 加入后按回车发送消息…");
        fflush(stdout);
        getchar();
        relay_peer *peers = NULL; size_t n = 0;
        CHECK(relay_peers(client, &peers, &n, err));
        if (n == 0) { fprintf(stderr, "还没有配对设备\n"); return 1; }
        const char *ids[] = {peers[0].device_id};
        relay_route route = {RELAY_DIRECT, ids, 1, NULL};
        CHECK(relay_send_text(client, route, "你好，Bob！", err));
        puts("已发送");
        free(peers);
    } else {
        if (argc < 3) { fprintf(stderr, "用法：%s bob <配对码>\n", argv[0]); return 2; }
        CHECK(relay_pair_redeem(client, argv[2], err));
        puts("配对成功，等待消息…");
        int64_t cursor = 0;
        for (int i = 0; i < 30; i++) {           /* 轮询拉取，最多等 30 秒 */
            CHECK(relay_pull(client, &cursor, 10, true, on_message, NULL, err));
            if (cursor > 0) break;
            sleep(1);
        }
    }
    relay_client_destroy(client);
    return 0;
}
```

运行（先按 README 把中继跑起来）：

```bash
./app alice          # 终端 1：记下配对码，先不要按回车
./app bob 123456     # 终端 2：用配对码加入
# 回到终端 1 按回车，Bob 应打印收到消息
```

仓库自带更完整的自测示例 `examples/relay-client.c`（三设备、直发/广播/
主题/二进制），`make && ./examples/relay-client http://127.0.0.1:3000`。

### 三种发送路由

```c
/* 点对点：指定一个接收者 */
const char *ids[] = {peer_device_id};
relay_route direct = {RELAY_DIRECT, ids, 1, NULL};
relay_send_text(client, direct, "hi", err);
relay_send_bytes(client, direct, buf, len, err);   /* 任意字节 */

/* 组播：发给配对组内所有其他设备（逐个加密封装） */
relay_route group = {.kind = RELAY_BROADCAST};
relay_send_text(client, group, "大家好", err);

/* 主题：先订阅，再发给订阅者（需给出订阅者 ID 列表） */
relay_subscribe(client, "demo/updates", err);
relay_route topic = {RELAY_TOPIC, ids, 1, "demo/updates"};
relay_send_text(client, topic, "有更新", err);
relay_unsubscribe(client, "demo/updates", err);
```

### 接收：拉取、游标与 ack

- `relay_pull(client, &cursor, limit, auto_ack, callback, ctx, err)`：
  `cursor` 从 0 开始，库会推进到最后一条已接受消息；**应用应把 cursor
  持久化**，重启后从保存值继续，避免重复处理。
- 回调返回 0 表示接受；`auto_ack=true` 时库自动 ack，消息从服务端队列
  删除。回调返回非 0 则停止且不 ack，该消息下次还会拉到。
- 实时性：可另开 WebSocket 连 `GET /v1/ws`（带 Bearer token）收新消息
  通知，收到通知后再 `relay_pull`；断线期间靠游标补拉，不丢消息。

### 注意事项（librelay 当前限制）

- **仅 `http://`**：`https://` 返回 `RELAY_UNSUPPORTED` 且不降级。生产
  环境把中继放在可信反向代理/隧道后终止 TLS，客户端连内网 http 地址；
  公网直连 http 会暴露 token 并允许公钥替换，不要这样部署。
- **token 不持久化**：每次 `relay_register` 都注册一台新设备。应用层如需
  固定设备身份，要自行保存 token 并走 HTTP API（见下），或接受每次启动
  重新注册 + 重新配对。
- **私钥文件**：32 字节原始 X25519 私钥，未加密，权限强制 0600；备份与
  保护责任在应用层。丢私钥 = 无法解密发给该设备的消息。
- API 为同步调用，同一进程内需串行化调用（共享防重放缓存）。

## 方式二：其他语言走 HTTP API

任何能发 HTTP 的语言都能接入，但**必须自己实现与 librelay 兼容的加密
信封**，服务端拒绝明文字段。步骤如下。

### 1. 生成密钥并注册

本地生成 X25519 密钥对，公钥 base64（32 字节）后注册：

```bash
curl -X POST http://127.0.0.1:3000/v1/devices \
  -H 'Content-Type: application/json' \
  -d '{"app_id":"my-chat","name":"Alice","public_key":"<base64 公钥>"}'
# 201 -> {"device_id":"...","token":"...","app_id":"my-chat","name":"Alice","group_id":"..."}
```

保存 `device_id` 与 `token`，后续请求带 `Authorization: Bearer <token>`。
token 只返回一次，丢失只能重新注册。

### 2. 配对

```bash
# Alice 创建配对码
curl -X POST http://127.0.0.1:3000/v1/pairing-codes -H "Authorization: Bearer $TOKEN_A"
# -> {"code":"123456","expires_at":...}

# Bob 兑换（与 Alice 进入同一配对组）
curl -X POST http://127.0.0.1:3000/v1/pairing-codes/123456/redeem \
  -H "Authorization: Bearer $TOKEN_B"

# 查看同组设备与各自公钥
curl http://127.0.0.1:3000/v1/peers -H "Authorization: Bearer $TOKEN_A"
```

### 3. 加密信封（必须与 librelay 兼容）

对每个接收者单独封装一份信封：

1. 随机生成 16 字节 `msg_id`、12 字节 `nonce`，取当前 Unix 秒 `ts`。
2. X25519(我的私钥, 对方公钥) 得共享秘密。
3. HKDF-SHA256 派生 32 字节会话密钥：salt = `msg_id` 原始字节，
   info = 字符串 `relay/v1`（无结尾 NUL）。
4. ChaCha20-Poly1305 加密明文，AAD 为字符串
   `app_id|sender|recipient|topic|ts|base64(msg_id)`
   （topic 无则为空串；`sender`/`recipient` 为 device_id）。
5. 信封 JSON：`{"v":1,"sender":"<device_id>","nonce":"<base64>",
   "ciphertext":"<base64，密文+16 字节 tag>","ts":<秒>,
   "msg_id":"<base64>"}`。

解密反之：校验 `ts` 在 ±300 秒内、`msg_id` 未处理过（防重放），
用发送者公钥（peers 接口获取）重复 2–4 步验签解密。

### 4. 发送 / 拉取 / ack

```bash
# 点对点发送（组播把 to_device_id 换成 "broadcast":true 并用 envelopes 数组
# 逐接收者封装；主题用 "topic":"demo/updates" + envelopes 数组）
curl -X POST http://127.0.0.1:3000/v1/messages \
  -H "Authorization: Bearer $TOKEN_A" -H 'Content-Type: application/json' \
  -d '{"to_device_id":"<Bob 的 device_id>","envelope":{...信封...}}'
# -> {"queued":1,"message_ids":[42]}

# Bob 拉取（since 为上次游标，首次 0）
curl 'http://127.0.0.1:3000/v1/messages?since=0&limit=100' \
  -H "Authorization: Bearer $TOKEN_B"
# -> 消息列表 + next_cursor；逐条解密后 ack
curl -X POST http://127.0.0.1:3000/v1/messages/42/ack \
  -H "Authorization: Bearer $TOKEN_B"

# 主题订阅/退订/列表
curl -X POST http://127.0.0.1:3000/v1/subscriptions \
  -H "Authorization: Bearer $TOKEN_B" -H 'Content-Type: application/json' \
  -d '{"topic":"demo/updates"}'
```

### 5. WebSocket 实时通知（可选）

连 `GET /v1/ws`（`Authorization: Bearer <token>` 或 `?token=<token>`），
新消息到达时服务端推送 `{"type":"message","message":{...}}`。
它只是通知通道：断线期间的消息仍靠 `GET /v1/messages` 游标补拉，
处理完 ack 才删除。

## 接入检查清单

- [ ] `app_id` 全应用统一且不与他人冲突
- [ ] 私钥本地 0600 保存，token 由应用层持久化（或接受重新注册）
- [ ] cursor 持久化，回调处理幂等（防重放靠 msg_id 去重 + 时间窗口）
- [ ] 生产环境 HTTPS 反向代理终止 TLS，不公网裸跑 http
- [ ] 错误处理覆盖 401（重新注册）、413（消息过大）、429（限流退避）
