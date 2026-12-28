# 把应用接入 relay

先在本机跑通 Alice 和 Bob 的双向通信，再把其中一个角色换成你的应用。
已有中继、准备自己实现客户端的读者可以直接看[HTTP 实验](#http-demo)。

## 1. 在两个终端里互发消息

以下命令都在仓库根目录执行。需要 C11 编译器、`make`、`ar`、SQLite 3 和
OpenSSL 的开发库，以及 `curl`。Debian/Ubuntu 可安装 `build-essential`、
`libsqlite3-dev`、`libssl-dev` 和 `curl`。

**终端 1：启动中继。** 保持进程运行。这里用内存数据库，停止进程即清空
本次实验的注册、配对和消息。要保留数据，将 `DATABASE_PATH` 改为可写文件路径。

```bash
make relayd
BIND_ADDR=127.0.0.1 PORT=3000 DATABASE_PATH=:memory: ./relayd
```

**终端 2：检查服务，编译并运行仓库自测。** `/readyz` 返回 `{"status":"ok"}`。
[自测程序](../examples/relay-client.c) 在一个进程中注册三台设备，由 Alice
发给 Bob 和 Carol，检查解密结果和 ack。末行应为 `relay-client self-test passed`。

```bash
curl -fsS http://127.0.0.1:3000/readyz
make example
./examples/relay-client http://127.0.0.1:3000
```

**仍在终端 2：编译下节的完整 C 程序，启动 Alice。** 下面的 `awk` 直接从
本文提取程序，无需手动整理代码。`make librelay.a` 也可单独构建客户端库。

```bash
make librelay.a
mkdir -p -m 700 target/pair-keys
awk '/^```c$/{p=1;next} /^```$/{if(p)exit} p' docs/integration.md > target/pair.c
cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Iinclude \
  target/pair.c librelay.a -lcrypto -o target/pair
./target/pair alice
```

**终端 3：启动 Bob，按提示输入 Alice 显示的六位配对码**，保留前导零。
若用两台物理设备，分别编译程序，让两端的 `127.0.0.1:3000` 通过认证隧道
指向同一台中继；不要把本例的 HTTP 直接暴露到公网。

```bash
./target/pair bob
```

Alice 应收到 `hello Alice`，Bob 应依次收到 `hello Bob`、`group` 和主题
`demo/updates` 上的 `update`，两端最后都打印 `done`。示例只轮询约 90 次，
请在启动 Alice 后尽快启动 Bob。超时就重新启动两个角色，用新的配对码。

## 2. 完整 C 客户端

每个进程只代表一台设备。Bob 在配对前先订阅，配对后主动问候；Alice 收到
问候才回复，因此不需要靠延时猜测 Bob 是否已准备好。

```c
#include <relay.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int receive(int64_t id, const char *sender, const char *topic,
                   const unsigned char *data, size_t len, void *context) {
    unsigned *received = context;
    if (printf("%lld from %s [%s]: ", (long long)id, sender,
               topic ? topic : "-") < 0 ||
        fwrite(data, 1, len, stdout) != len || putchar('\n') == EOF ||
        fflush(stdout) == EOF) return 1;
    ++*received;
    return 0;
}

#define CHECK(call) do { int rc = (call); if (rc != RELAY_OK) { \
    fprintf(stderr, "%s: %s (%d)\n", #call, err, rc); goto done; \
} } while (0)

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "alice") && strcmp(argv[1], "bob"))) {
        fprintf(stderr, "usage: %s alice|bob\n", argv[0]);
        return 2;
    }
    const bool alice = !strcmp(argv[1], "alice");
    const char *path = alice ? "target/pair-keys/a.key" : "target/pair-keys/b.key";
    const char *topic = "demo/updates";
    relay_client *client = NULL;
    relay_peer *peers = NULL;
    relay_error err;
    size_t n = 0;
    int result = 1;
    int64_t cursor = 0;
    unsigned received = 0;
    const unsigned expected = alice ? 1u : 3u;

    CHECK(relay_client_create("http://127.0.0.1:3000", "pair-demo", argv[1],
                              path, &client, err));
    CHECK(relay_register(client, err));
    printf("%s: %s\n", argv[1], relay_device_id(client));
    if (alice) {
        char code[7];
        CHECK(relay_pair_create(client, code, err));
        printf("code: %s\n", code);
        fflush(stdout);
    } else {
        char input[16];
        fputs("code: ", stdout);
        fflush(stdout);
        if (!fgets(input, sizeof input, stdin)) goto done;
        input[strcspn(input, "\r\n")] = '\0';
        CHECK(relay_subscribe(client, topic, err));
        CHECK(relay_pair_redeem(client, input, err));
        CHECK(relay_peers(client, &peers, &n, err));
        if (n != 1) { fputs("expected one peer\n", stderr); goto done; }
        const char *ids[] = {peers[0].device_id};
        relay_route request = {RELAY_DIRECT, ids, 1, NULL};
        CHECK(relay_send_text(client, request, "hello Alice", err));
    }

    for (unsigned i = 0; i < 90 && received < expected; ++i) {
        if (i) sleep(1);
        CHECK(relay_pull(client, &cursor, 10, true, receive, &received, err));
    }
    if (received != expected) {
        fprintf(stderr, "expected %u messages, got %u\n", expected, received);
        goto done;
    }
    if (alice) {
        CHECK(relay_peers(client, &peers, &n, err));
        if (n != 1) { fputs("expected one peer\n", stderr); goto done; }
        const char *ids[] = {peers[0].device_id};
        relay_route direct = {RELAY_DIRECT, ids, 1, NULL};
        relay_route group = {.kind = RELAY_BROADCAST};
        relay_route updates = {RELAY_TOPIC, ids, 1, topic};
        const unsigned char bytes[] = {'g', 'r', 'o', 'u', 'p'};
        CHECK(relay_send_text(client, direct, "hello Bob", err));
        CHECK(relay_send_bytes(client, group, bytes, sizeof bytes, err));
        CHECK(relay_send_text(client, updates, "update", err));
    } else {
        CHECK(relay_unsubscribe(client, topic, err));
    }
    puts("done");
    result = 0;
done:
    free(peers);
    relay_client_destroy(client);
    return result;
}
```

## 3. 换成自己的应用

### 身份和密钥

1. **选定 `app_id`**。它是同一中继上的应用命名空间，不是登录凭据。不同
   `app_id` 之间不能配对、发现设备或投递。建议为测试和生产分配不同的值。
   `app_id` 最多 128 字节，设备名 `name` 和主题 `topic` 各最多 256 字节。
   三者都用 UTF-8，不能为空、全为空格或包含 ASCII 控制字符；`app_id` 和
   `topic` 还不能含 `|`，因为它是认证数据的分隔符。
2. **每台设备创建一个客户端**。`relay_client_create` 复制配置，加载 `key_path`
   指向的私钥，仅在文件不存在时生成。父目录须事先创建，建议权限 `0700`。
   私钥文件是 **32 字节未加密的 X25519 原始私钥**，必须是当前有效用户拥有的
   普通文件，权限恰为 `0600`，不能是符号链接。不要让不同设备共享文件。
3. **注册一次**。`relay_register` 提交公钥，得到设备标识 `device_id` 和
   Bearer token。`relay_device_id(client)` 注册前为 `NULL`，成功后返回借用的
   字符串，销毁客户端后失效。设备名可以重复，不要拿它寻址。
4. **配对并核对设备**。新设备各自成组。`relay_pair_create` 将六位数字和
   结尾 NUL 写入 `char code[7]`。通过可信渠道交给另一台设备，在 600 秒内
   用 `relay_pair_redeem` 兑换一次。只有兑换设备移入创建者当前的配对组，
   不合并两组。增加第三台设备要新建配对码。
5. **发现对端**。`relay_peers` 返回同一应用、同组且不含自己的设备数组。
   每个 `relay_peer` 有 `device_id`、`name`、`public_key`。空列表可以成功；
   示例检查只有一个对端才用下标 0。实际应用应选定并核对目标 ID 和公钥。
   用完对整个数组 `free(peers)` 一次，之后不能再用指向其中字段的指针。

**先决定如何恢复设备。** `librelay` 的高层客户端只持久化私钥，不保存设备 ID
和 token 到磁盘，也没有公开的 token 导出、导入或恢复接口。销毁再创建，即使
加载同一把私钥，注册后也是新设备，须重新配对、订阅，不能接管旧队列。
必须跨进程保留身份时，从首次注册起就由应用管理 HTTP 请求，安全保存中继地址、
`app_id`、设备 ID、token 和对应私钥。C 应用也可以只用库的密钥和信封函数。

### 三种发送路由

上面程序里的 `relay_route` 按值传递，字段依次是 `kind`、`ids`、`count`、`topic`。
这里的 `ids` 是设备 ID 字符串数组，不是公钥、配对组 ID 或设备名。

| 场景 | 程序中的路由及调用 | 接收者怎么选 |
| --- | --- | --- |
| 给一台设备发命令或答复 | `direct`：`relay_send_text(client, direct, "hello Bob", err)` | `RELAY_DIRECT`，恰好一个同组对端，主题为 `NULL` |
| 把同一份状态同步到组内其他设备 | `group`：`relay_send_bytes(client, group, bytes, sizeof bytes, err)` | `RELAY_BROADCAST`，不传 ID，`count` 为 0、主题为 `NULL`；库取当前所有 peers |
| 只通知选择接收更新的设备 | `updates`：`relay_send_text(client, updates, "update", err)` | `RELAY_TOPIC`，同时提供主题和已订阅的目标 ID；目标不得重复 |

`relay_send_text` 按 `strlen` 计算长度，不发送末尾 NUL。含零字节的内容用
`relay_send_bytes` 并传实际字节数。两者都会重新查询 peers，对**每个接收者**
分别加密，生成一份带认证信息的 JSON 对象（信封）。一次发送需有 1 至 1000 个
接收者。成功表示已入队，不表示对方已读。

主题是精确匹配的字符串。接收方先 `relay_subscribe`，不再接收时调用
`relay_unsubscribe`。没有查询全体订阅者的接口，发送方要通过应用自己的逻辑
维护名单。服务端允许同一 `app_id` 下跨组投递给订阅者，不含发送者；但库的
发送和拉取都只能从 peers 找到同组公钥。**两端都用高层库时，先配对再做主题通信。**

### 调用和内存约定

- 引入公共头文件 [include/relay.h](../include/relay.h)。客户端只需链接
  `librelay.a` 和 `-lcrypto`，不需要 SQLite。库是同步的，进程内所有客户端
  共享防重放缓存和缓冲区预算，用同一工作线程或锁串行调用。不要在接收回调里
  调库，包括发送回复和手动 ack。
- 输入参数只在调用期间借用。返回 `int` 的函数成功为 `RELAY_OK`（0），失败时
  用 `relay_error err`（`char[256]`）接收诊断；不需要诊断可传 `NULL`。
  失败后除拉取游标外，不依赖输出值。用 `relay_client_destroy` 销毁客户端。
- 自管 HTTP 时，`relay_key_generate` 或 `relay_key_load` 得到的密钥用
  `relay_key_free` 释放。`relay_key_save` 会原子替换目标文件，勿误覆盖旧密钥。
  `relay_key_public` 把 Base64 公钥写入 `char out[45]`。
- `relay_seal` 的参数顺序是本地密钥、数据、长度、对端 Base64 公钥、应用 ID、
  发送者 ID、接收者 ID、主题、JSON 输出地址、错误缓冲区。`relay_open` 依次接收
  本地密钥、信封 JSON、可信发送者的 Base64 公钥、应用 ID、本机 ID、主题、
  明文指针输出地址、长度输出地址、错误缓冲区。它从信封读取 `sender`，应用仍须核对
  外层身份。两者的输出 `char *` 和 `unsigned char *` 分别由调用者 `free`。
  后者附加一个不计入长度的 NUL，仍须按长度处理二进制数据。

## 4. 可靠接收

### 拉取一页，逐条提交

示例中的 `relay_pull(client, &cursor, 10, true, receive, &received, err)`
从 `int64_t cursor = 0` 开始，按队列 `id` 升序取 `id > cursor` 的未过期消息。
第三个参数 `limit` 为 1 至 1000，第四个参数为 `auto_ack`。每次只取一页，
也可能因响应大小提前截断。持续补拉直到成功且游标不再变化，再等待通知或定时轮询。

库检查路由、获取发送者公钥、验证并解密后才调用 `receive`。`id` 是服务端
队列编号，`sender` 是发送设备 ID，非主题消息的 `topic` 为 `NULL`。`data` 可能
包含零字节，以 `len` 为准。指针参数中的消息内容只在回调期间有效，要异步处理
就复制到应用拥有的存储中。`context` 原样透传，示例用来累计收到的条数。

| 发生了什么 | 库的动作 | 应用的动作 |
| --- | --- | --- |
| 回调返回 0 | 记住信封 `msg_id`，更新 `*cursor = id`，若启用自动 ack 再请求删除 | 只在处理完成或可靠写入本地队列后返回 0 |
| 回调返回非 0 | 返回 `RELAY_CALLBACK`，停止本页，不缓存、不推进、不 ack 当前条 | 修复业务错误后从现有游标重试 |
| 解密或查找发送者失败 | 不调用当前条的回调，保留此前进度 | 查时钟、密钥、配对和路由；不要跳到页尾 |
| 自动 ack 失败 | 拉取返回错误，但当前条已接受，游标已推进 | 在回调外用 `relay_ack(client, id, err)` 重试；不要回退游标 |

**持久化方案。** 用中继地址、`app_id`、本机 `device_id` 区分收件箱。把业务变更、
最后接受的 `id` 和待 ack 的 `id` 在同一事务中落盘，提交成功才让回调返回 0。
用 `auto_ack=false` 时，拉取返回后逐个调用 `relay_ack`，成功才移除待办；即使
拉取中途失败，也要处理此前已提交的待办。重连时先恢复同一身份、补发待办，再从
保存的游标拉取。删除是幂等的，推进游标本身不会删除任何消息。新设备从 0 开始。

示例仅打印并自动 ack，不提供崩溃恢复。自动模式也要检查错误后的游标，不能把
整页错误都当作 ack 失败。已接受但未删除的信封若再次从旧游标读到，可能触发
`RELAY_REPLAY`。业务重发还可能得到全新的队列 ID 和信封，重要操作应在加密内容里
另带稳定的业务 ID 做幂等处理。

### WebSocket 只负责唤醒接收端

自管 token 的客户端可用标准 WebSocket 库连接 `ws://127.0.0.1:3000/v1/ws`，
公网用 `wss://`。在 `GET /v1/ws` 升级请求中带 `Authorization: Bearer <token>`，
成功为 101。不能设置请求头时才用 `/v1/ws?token=<token>`，避免 URL 进入日志。
高层 `librelay` 没有 WebSocket 接口，也不能取出注册 token；只用它时定时拉取即可。

1. 建连后立即用同一设备的游标补拉，覆盖握手前的空档。
2. 收到文本帧时检查 `type` 是否为 `message`。其中 `message` 是与拉取结果相同的
   队列对象。合并通知，唤醒同一个拉取循环；不要在两个通道各解密一遍。
3. 让 WebSocket 库处理掩码、ping/pong 和关闭握手。断线时退避重连，期间继续
   定时拉取。推送不推进游标，也不代替 HTTP 发送或 ack。

<a id="http-demo"></a>

## 5. HTTP 实验：从注册到删除消息

保持第 1 节的中继运行。以下命令按顺序在**同一个新 Bash 会话**执行，需要
`curl`（支持 `--fail-with-body`）、`jq` 和 Node.js 22 或 24。curl 负责 HTTP，
Node.js 内置的 `node:crypto` 负责本地加解密，不需要安装 npm 包。实验把两台设备
放在一台机器上，密钥和 token 只在本次会话中使用。仅在可信、独占的测试环境运行，
不要启用命令跟踪；正式应用不要通过进程参数、环境变量或日志传递凭据。

### 5.1 各自生成密钥并注册

`new_key` 用 JWK 在本地保存密钥对。JWK 的 `x` 是 Base64URL，注册时必须转成
**标准 Base64**。下面只把公钥送到中继。`curl -d` 自动使用 POST；其余读取用 GET。

```bash
set -euo pipefail
BASE=http://127.0.0.1:3000
APP=wire-demo
TOPIC=demo/updates
JSON='Content-Type: application/json'

new_key() {
  node -e 'const {privateKey} = require("node:crypto").generateKeyPairSync("x25519");
           console.log(JSON.stringify(privateKey.export({format:"jwk"})))'
}
public_key() {
  node -e 'console.log(Buffer.from(JSON.parse(process.env.KEY).x,"base64url").toString("base64"))'
}
register() {
  local request
  request=$(jq -nc --arg app "$APP" --arg name "$1" --arg pk "$2" \
    '{app_id:$app,name:$name,public_key:$pk}')
  curl -sS --fail-with-body -H "$JSON" -d "$request" "$BASE/v1/devices"
}
KEY_A=$(new_key)
KEY_B=$(new_key)
PUB_A=$(KEY="$KEY_A" public_key)
PUB_B=$(KEY="$KEY_B" public_key)
A=$(register Alice "$PUB_A")
B=$(register Bob "$PUB_B")
ID_A=$(jq -er .device_id <<<"$A")
ID_B=$(jq -er .device_id <<<"$B")
AUTH_A="Authorization: Bearer $(jq -er .token <<<"$A")"
AUTH_B="Authorization: Bearer $(jq -er .token <<<"$B")"
curl -sS --fail-with-body -H "$AUTH_A" "$BASE/v1/devices/me" | jq .
```

`POST /v1/devices` 成功为 201，返回 `device_id`、`group_id`、`app_id`、`name` 和
`token`。两个 ID 各为 32 个小写十六进制字符，token 为 64 个。token 只返回这一次，
服务端只存它的 SHA-256 哈希。后续请求带相应设备的认证头。`GET /v1/devices/me`
可确认当前身份和公钥，不能找回 token。

### 5.2 Alice 建码，Bob 兑换，双方核对公钥

```bash
CODE=$(curl -sS --fail-with-body -H "$AUTH_A" -H "$JSON" -d '{}' \
  "$BASE/v1/pairing-codes" | jq -er .code)
curl -sS --fail-with-body -H "$AUTH_B" -H "$JSON" -d '{}' \
  "$BASE/v1/pairing-codes/$CODE/redeem" | jq .

peer_key() {
  curl -sS --fail-with-body -H "$1" "$BASE/v1/peers" |
    jq -er --arg id "$2" '.peers[] | select(.device_id == $id) | .public_key'
}
TO_B=$(peer_key "$AUTH_A" "$ID_B")
FROM_A=$(peer_key "$AUTH_B" "$ID_A")
test "$TO_B" = "$PUB_B"
test "$FROM_A" = "$PUB_A"
```

建码响应含 `code` 和 `expires_at`，兑换响应含新的 `group_id`。`GET /v1/peers`
返回 `peers` 数组，成员包含 `device_id`、`group_id`、`created_at`、`app_id`、
`name` 和 `public_key`。这里用双方本地的公钥作对照；分处两端时可通过独立可信
渠道核对公钥指纹。仅依赖 peers 就是在信任中继提供的身份与公钥绑定。

### 5.3 实现 v1 信封

对每个接收者分别执行以下步骤，组播也不能把同一份密文复制给多台设备。

1. 取整数 Unix 秒 `ts`。用密码学安全随机源独立生成 16 字节 `msg_id` 和
   12 字节 `nonce`。二进制字段都用标准 Base64（`+/` 字母表，按需补 `=`，无换行）。
2. 以本机 X25519 私钥和对方的 32 字节原始公钥协商 32 字节共享秘密。解密时
   换成本机接收私钥和可信发送者公钥。协商失败则终止。
3. HKDF-SHA256 的输入密钥材料为上述共享秘密，`salt` 为 `msg_id` 的 **16 个原始
   字节**，`info` 为 ASCII `relay/v1`（8 字节，无结尾 NUL），输出 32 字节。
4. 附加认证数据（AAD）是按下式拼接的 UTF-8 字节，无引号、换行或结尾 NUL：
   `app_id|sender|recipient|topic|ts|base64(msg_id)`。`sender`、`recipient` 用实际
   设备 ID，`ts` 用十进制秒。点对点和组播的主题是空串，保留两个分隔符，即
   `app_id|sender|recipient||ts|base64(msg_id)`。不要使用字面量 `null`、队列
   `id`、`created_at` 或 JSON 序列化后的转义文本。
5. 用派生密钥、nonce 和 AAD 做 ChaCha20-Poly1305。将 **密文后接 16 字节认证
   标签**，整体 Base64 编码一次。信封恰好有下面六个字段，外层另带路由。

| 字段 | JSON 值 |
| --- | --- |
| `v` | 整数 `1` |
| `sender` | 发送设备的 `device_id` 字符串 |
| `nonce` | 12 字节随机数的 Base64 字符串 |
| `ts` | 非负整数，单位秒，不能用毫秒或字符串 |
| `msg_id` | 16 字节随机 ID 的 Base64 字符串 |
| `ciphertext` | `Base64(密文字节 + 标签字节)`，即使明文为空，解码后也至少 16 字节 |

下面的 `wire` 有两种操作：`seal` 输出一份信封，`open` 验证并打印本次实验的
一页消息。`KEY` 和 `PEER` 分别是本地私钥 JWK 和已核对的对端公钥。演示固定
Alice 发、Bob 收，所以两端的 AAD 都按 Alice、Bob 排列，不能随本机角色交换。

```bash
wire() {
  node - "$APP" "$ID_A" "$ID_B" "$@" <<'JS'
const c = require('node:crypto');
const assert = require('node:assert/strict');
const [app, sender, recipient, op, topic, text] = process.argv.slice(2);
const b64 = bytes => bytes.toString('base64');
function raw(s, size) {
  assert.equal(typeof s, 'string');
  const buf = Buffer.from(s, 'base64');
  assert.equal(b64(buf), s);
  if (size !== undefined) assert.equal(buf.length, size);
  return buf;
}
const privateKey = c.createPrivateKey({format:'jwk', key:JSON.parse(process.env.KEY)});
const x = raw(process.env.PEER, 32).toString('base64url');
const publicKey = c.createPublicKey({format:'jwk', key:{kty:'OKP', crv:'X25519', x}});
const secret = c.diffieHellman({privateKey, publicKey});
function derive(e) {
  return Buffer.from(c.hkdfSync('sha256', secret, raw(e.msg_id, 16),
                                Buffer.from('relay/v1'), 32));
}
function aad(e, channel) {
  return Buffer.from([app, sender, recipient, channel, e.ts, e.msg_id].join('|'));
}
const alg = 'chacha20-poly1305';
const opts = {authTagLength:16};
if (op === 'seal') {
  const nonce = c.randomBytes(12);
  const e = {v:1, sender, nonce:b64(nonce), ts:Math.floor(Date.now()/1000),
             msg_id:b64(c.randomBytes(16))};
  const enc = c.createCipheriv(alg, derive(e), nonce, opts);
  enc.setAAD(aad(e, topic));
  e.ciphertext = b64(Buffer.concat([enc.update(text, 'utf8'), enc.final(), enc.getAuthTag()]));
  console.log(JSON.stringify(e));
} else {
  assert.equal(op, 'open');
  const page = JSON.parse(process.env.PAGE);
  const seen = new Set();
  let last = 0;
  for (const m of page.messages) {
    assert(Number.isSafeInteger(m.id) && m.id > last);
    assert.equal(m.sender_id, sender);
    assert.equal(m.recipient_id, recipient);
    assert(m.topic === null || m.topic === topic);
    const e = m.envelope;
    assert.equal(Object.keys(e).length, 6);
    assert.equal(e.v, 1);
    assert.equal(e.sender, sender);
    assert(Number.isSafeInteger(e.ts) && e.ts >= 0);
    assert(Math.abs(Math.floor(Date.now()/1000) - e.ts) <= 300);
    const ct = raw(e.ciphertext);
    assert(ct.length >= 16);
    const dec = c.createDecipheriv(alg, derive(e), raw(e.nonce, 12), opts);
    dec.setAAD(aad(e, m.topic ?? ''));
    dec.setAuthTag(ct.subarray(-16));
    const data = Buffer.concat([dec.update(ct.subarray(0, -16)), dec.final()]);
    assert(!seen.has(e.msg_id));
    console.log(m.id, m.topic, data.toString('utf8'));
    seen.add(e.msg_id);
    last = m.id;
  }
  assert.equal(page.next_cursor, last);
}
JS
}
```

接收时先核对外层 `recipient_id` 和本机、`sender_id` 和信封 `sender`，按该
发送者查可信公钥。重建 AAD，验证标签成功后才可使用明文。中继检查部分结构和
路由，不会代替接收者做认证；入队成功不保证信封能被 `librelay` 解开。

**防重放有两道检查。** `librelay` 要求 `ts` 与本机当前时间相差不超过 300 秒，
并在认证成功后检查原始 `msg_id`。进程内 FIFO 只记最近 4096 个已接受的 ID，
所有客户端共享，重启即清空。`relay_open` 成功就记入，`relay_pull` 在回调接受后
才记入。上面 `seen` 只覆盖本次单页实验；实际客户端要跨页维护缓存，跨重启防重放
则需持久化去重状态。队列 `id` 用于 ack 和游标，不能替代 `msg_id`。

### 5.4 Bob 订阅，Alice 各发一条

```bash
SUB=$(jq -nc --arg t "$TOPIC" '{topic:$t}')
curl -sS --fail-with-body -H "$AUTH_B" -H "$JSON" -d "$SUB" \
  "$BASE/v1/subscriptions" | jq .
curl -sS --fail-with-body -H "$AUTH_B" "$BASE/v1/subscriptions" | jq .

send() {
  curl -sS --fail-with-body -H "$AUTH_A" -H "$JSON" -d "$1" "$BASE/v1/messages" | jq .
}
E=$(KEY="$KEY_A" PEER="$TO_B" wire seal '' 'hello Bob')
send "$(jq -nc --arg to "$ID_B" --argjson e "$E" '{to_device_id:$to,envelope:$e}')"

E=$(KEY="$KEY_A" PEER="$TO_B" wire seal '' 'group')
send "$(jq -nc --arg to "$ID_B" --argjson e "$E" \
  '{broadcast:true,envelopes:[{to:$to,envelope:$e}]}')"

E=$(KEY="$KEY_A" PEER="$TO_B" wire seal "$TOPIC" 'update')
send "$(jq -nc --arg to "$ID_B" --argjson e "$E" --arg t "$TOPIC" \
  '{topic:$t,envelopes:[{to:$to,envelope:$e}]}')"
```

`POST /v1/subscriptions` 返回 `{"ok":true}`，GET 返回自己的 `topics` 数组。
`POST /v1/messages` 顶层路由三选一：

- `to_device_id` 只配单个 `envelope`，点对点不能传 `envelopes` 数组。
- `broadcast:true` 或 `topic` 用非空 `envelopes` 数组，每项仅有 `to` 和
  `envelope`。这里 Bob 是唯一目标。多人时要为每个目标替换公钥和 AAD 中的
  接收者，重新生成信封。服务端也有单信封扇出路径，但同一份信封不能通过多个
  接收者的认证，不要用它做多收件人投递。
- 显式目标不能重复，任一目标不符合路由条件会使整次请求失败。成功响应的
  `queued` 是入队条数，`message_ids` 是队列编号数组。数组投递按目标 ID 排序，
  不要假设响应顺序等于请求顺序。上面三次请求应各返回 `queued: 1`。

### 5.5 Bob 拉取、解密、逐条 ack，再退订

本例是新设备的三条短消息，在默认配置下一页就能读完。请在发送后五分钟内执行。
验证或解密失败时 `set -e` 会使脚本停止，不继续删除消息。

```bash
CURSOR=0
pull() {
  curl -sS --fail-with-body -H "$AUTH_B" "$BASE/v1/messages?since=$CURSOR&limit=100"
}
PAGE=$(pull)
jq -e '.messages | length == 3' <<<"$PAGE"
KEY="$KEY_B" PEER="$FROM_A" PAGE="$PAGE" wire open "$TOPIC"
for id in $(jq -r '.messages[].id' <<<"$PAGE"); do
  curl -sS --fail-with-body -H "$AUTH_B" -H "$JSON" -d '{}' \
    "$BASE/v1/messages/$id/ack" | jq -e '.ok == true'
  CURSOR=$id
done
curl -sS --fail-with-body -H "$AUTH_B" "$BASE/v1/messages?since=0&limit=100" |
  jq -e '.messages == []'
curl -sS --fail-with-body -H "$AUTH_B" -H "$JSON" -d "$SUB" \
  "$BASE/v1/subscriptions/unsubscribe" | jq .
```

拉取响应含 `messages` 和 `next_cursor`。每条有 `id`、`sender_id`、`recipient_id`、
`topic`（无主题为 JSON `null`）、`created_at`、`expires_at` 和 `envelope`。
未指定时 `since=0`、`limit=100`。`next_cursor` 为本页最后一条的 `id`，空页
等于传入的 `since`。整页成功才可直接使用它，否则只保存已连续接受的进度。
生产中用能无损处理 64 位整数的 JSON 解析器，不能将大 ID 舍入成浮点数。

`POST /v1/messages/{id}/ack` 仅删除当前设备自己的这一条，重复确认也返回
`{"ok":true}`。上面的最后一次拉取特意从 0 检查删除结果。退订不会替你 ack。
实验结束后退出该 Bash 会话。

## 6. 故障排查

### C 返回码

| 返回码 | 先查什么，如何恢复 |
| --- | --- |
| `RELAY_INVALID` | 检查地址、参数、注册顺序、路由 ID、消息大小、游标和页长。已注册的客户端不能再注册 |
| `RELAY_UNSUPPORTED` | 库只接受 `http://host[:port]`，不支持路径前缀；`https://` 不会自动降级。改用本地认证隧道或自管 TLS 请求 |
| `RELAY_PERMISSIONS` / `RELAY_IO` | 检查私钥所有者、类型、权限和 32 字节长度，以及目录权限、网络和超时；不要因读取失败就覆盖私钥 |
| `RELAY_MEMORY` | 检查内存和缓冲区压力，缩小单次发送、接收规模 |
| `RELAY_NO_PEER` | 对端不在当前 peers，或组播接收者数量不在 1 至 1000。刷新列表，核对是否换组或重新注册 |
| `RELAY_CRYPTO` / `RELAY_AUTH` | 前者检查密钥协商、随机源和加密初始化；后者是信封认证失败，核对公钥、AAD、密文和标签，不能当作 HTTP 鉴权失败 |
| `RELAY_EXPIRED` / `RELAY_REPLAY` | 校时并核对发送时间；对重复信封核查已处理记录和待 ack 队列，不能再次执行业务操作 |
| `RELAY_CALLBACK` | 回调拒收，修复业务处理后再拉取 |
| `RELAY_PROTOCOL` | 检查响应结构、游标、路由、信封字段及代理。库要求响应有单个 `Content-Length`，不支持 `Transfer-Encoding` |
| `RELAY_HTTP` | `err` 中有 HTTP 状态和诊断，按下表处理 |

### HTTP 错误

例如 `{"error":{"code":"unauthorized","message":"Unauthorized"}}`。按状态码和
`error.code` 分支，不要依赖 `message` 文案。排查 curl 失败时查看响应体，避免打印认证头。

| HTTP / `error.code` | 处理方式 |
| --- | --- |
| 400 `bad_request` | 检查 JSON、路由、Base64、六位码格式和是否已同组。任何层级都不要出现 `payload`、`plaintext`、`plain_text`、`text`、`body`、`content` 这些字段名（不区分大小写） |
| 401 `unauthorized` | 用 `/v1/devices/me` 检查认证头和中继地址；token 丢失只能重新注册新设备 |
| 404 `not_found` | 检查路径、应用、配对组、订阅。不存在、已用或过期的码也返回 404。不要循环猜码，核实后重新建码 |
| 405 `method_not_allowed` | 核对 GET / POST，特别是兑换、ack、退订均为 POST |
| 408 `request_timeout` | 检查网络、代理和请求耗时；发送结果不明时先按业务 ID 核对，避免盲目重发 |
| 413 `too_large` | 缩小请求头或整个 JSON 请求体，减少单批接收者（最多 1000）。计算时计入每份信封、标签和 Base64 开销 |
| 429 `rate_limited` | IP 或设备限流。降低轮询频率，合并通知，加随机抖动做指数退避 |
| 500 `internal_error` / 503 `unavailable` | 查 `/readyz`、中继日志、数据库和容量。对读取和幂等 ack 有界重试 |

兑换失败还有单独限制：查不到有效码时按兑换设备计数，达到 5 次后窗口内继续
兑换也返回 404，等最后一次计数后 600 秒再试。用同组设备兑换有效码则返回 400，
该码累计 5 次同组尝试即作废。

## 7. 上线前检查

- [ ] 每台设备有独立私钥。私钥、token、配对码和明文不进日志或版本库；备份和恢复流程已验证。
- [ ] 公网链路用 HTTPS/WSS 或认证隧道。明文 HTTP 会暴露 token，也允许替换公钥。
  高层库信任中继返回的公钥；服务端能看到设备关系、路由、主题、消息大小和时间，不把秘密放在这些字段里。
- [ ] 已决定是否保留注册身份。用同一身份恢复时同时恢复游标、去重记录和待 ack 列表；新身份重新配对并订阅。
- [ ] 已验证回调拒收、ack 超时、断线重连和重复投递。业务处理幂等，失败时不会无条件跳过整页。
- [ ] 设备已校时。`MESSAGE_TTL_DAYS` 默认 7 天是队列保留期，**不是可解密期限**。
  即使消息仍在队列，超过 ±300 秒窗口也会导致库停止本页。若某条持续阻塞，
  先用同一身份核查原始队列记录，按业务策略隔离或明确放弃后再按 ID 确认，并请求发送方重新封装。
  高层库不会在解密失败时向回调提供该条 ID，不要猜测 `cursor + 1`。
- [ ] 按完整 HTTP 请求体做容量测试。`MAX_MESSAGE_BYTES` 默认 4194304 字节，
  `librelay` 的请求体上限为 64 MiB。需要分批时用显式目标逐批封装。

部署和配置见 [README](../README.md)，线协议和威胁模型见 [protocol.md](protocol.md)。
