# relay — 通用端到端加密中继

`relay` 是一个用 C11 写的通用端到端加密中继：服务端 `relayd` 只存储和转发
密文信封，永远不解密；客户端库 `librelay` 强制端到端加密。任何应用都可以
接入——用 `app_id` 做命名空间隔离，不同应用的设备、配对、消息、主题互不可见。

- 服务端：单二进制 `relayd`，poll 事件循环单线程非阻塞 IO，依赖仅
  SQLite + OpenSSL libcrypto。
- 加密：X25519 密钥协商 + HKDF-SHA256 + ChaCha20-Poly1305（OpenSSL EVP，
  不自创算法）。私钥只存客户端本地（文件权限 0600），服务端只见公钥和密文，
  没有明文模式——带明文字段的请求会被直接拒绝。
- 投递：点对点、配对组组播、主题订阅发布；离线队列持久化、游标补拉、
  ack 删除、TTL 过期清理、WebSocket 实时推送。
- 生产特性：结构化日志、优雅停机、IP + token 两级限流、连接/请求超时、
  大小限制、健康/就绪/版本接口、统一 JSON 错误、ASan/UBSan 测试。

协议细节、信封格式、错误码与威胁模型见 [docs/protocol.md](docs/protocol.md)。

## 快速开始

```bash
docker run -d --name relay --restart unless-stopped -p 3000:3000 \
  -v relay-data:/data ghcr.io/mioyulin/relay:latest
curl http://127.0.0.1:3000/healthz
```

## 接入

本机中继启动后，在仓库根目录运行[三设备自测](examples/relay-client.c)：

```bash
make example
./examples/relay-client http://127.0.0.1:3000
```

各设备用同一 `app_id` 注册并配对，按接收者公钥分别加密。接收端按游标
拉取，解密并处理成功后再 ack。WebSocket 可用于通知接收端补拉。

- **C 应用**：引入 `<relay.h>`，链接 `librelay.a -lcrypto`。库仅支持
  `http://`，请走回环地址或认证隧道；重启后不能用私钥恢复注册身份。
- **其他语言**：走 HTTP API，自行保管私钥和 token，实现 v1 信封的加密、认证解密和防重放。

[接入指南](docs/integration.md) 提供双终端互发程序、三种路由、游标与 ack
恢复策略，以及可直接运行的 curl 和加解密示例。

## 配置

环境变量，启动时校验，非法值报错退出：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `3000` | HTTP 端口 |
| `BIND_ADDR` | `0.0.0.0` | 监听地址 |
| `DATABASE_PATH` | `relay.sqlite` | SQLite 文件路径（WAL） |
| `MESSAGE_TTL_DAYS` | `7` | 离线消息保留天数 |
| `MAX_MESSAGE_BYTES` | `4194304` | 单条信封大小上限 |
| `RATE_LIMIT_PER_MINUTE` | `600` | 每 IP/token 每分钟请求上限 |
| `LOG_LEVEL` | `info` | 日志级别 |
| `MAX_CONNECTIONS` | `1024` | 最大并发连接 |
| `REQUEST_TIMEOUT_SECONDS` | `30` | 请求超时 |

## 部署方式

部署完成后中继地址即 `http://<服务器IP>:3000` 或反向代理后的 `https://<域名>`。

### 方式一：预构建 Docker 镜像（推荐）

```bash
docker run -d --name relay --restart unless-stopped -p 3000:3000 \
  -v relay-data:/data ghcr.io/mioyulin/relay:latest
```

镜像由 GitHub Actions 发布到 GHCR，非 root 用户运行，带健康检查。

### 方式二：Docker Compose

仓库自带 `compose.yaml`（默认拉预构建镜像、只绑 127.0.0.1、只读文件系统、
丢弃全部 capability；文件内注释了切换源码构建的方法）：

```bash
git clone https://github.com/MIOYULIN/relay.git
cd relay
docker compose up -d
docker compose logs -f
```

### 方式三：Docker 源码构建

```bash
git clone https://github.com/MIOYULIN/relay.git
cd relay
docker build -t relay .
docker run -d --name relay --restart unless-stopped -p 3000:3000 \
  -v relay-data:/data relay
```

### 方式四：源码编译 + systemd（无 Docker）

依赖：C 编译器、SQLite3 与 OpenSSL 开发库
（Debian/Ubuntu：`apt install gcc make libsqlite3-dev libssl-dev`）。

```bash
git clone https://github.com/MIOYULIN/relay.git
cd relay
make
sudo useradd --system --home /var/lib/relay relay
sudo make install
sudo install -m 0644 deploy/relayd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now relayd
sudo systemctl status relayd
```

自带 unit 含沙箱加固（ProtectSystem、NoNewPrivileges 等），默认只监听
127.0.0.1，配合反向代理对外；需要改配置写 `/etc/relayd.env`。

### 方式五：源码直接运行（开发/临时试用）

```bash
git clone https://github.com/MIOYULIN/relay.git
cd relay
make
./relayd
```

### HTTPS 反向代理（生产推荐）

`relayd` 本身只提供 HTTP，公网部署用 Caddy 或 Nginx 做 HTTPS/WSS 终止。
Caddy 示例（自动签发证书）：

```
relay.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

Nginx 示例（需自行配置证书）：

```nginx
server {
    listen 443 ssl;
    server_name relay.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600s;
    }
}
```

## 生产部署清单

- **HTTPS**：公网必须经反向代理终止 TLS；只监听 127.0.0.1 或内网地址。
- **备份**：定期备份 SQLite 数据库文件（WAL 模式，备份时用
  `sqlite3 relay.sqlite ".backup backup.sqlite"` 或停机拷贝三件套）。
- **监控**：探活 `/healthz`，就绪 `/readyz`，版本 `/version`；
  日志为结构化文本输出到 stderr，接入 journald/容器日志即可。
- **容量与限流**：按规模调 `MAX_CONNECTIONS`、`RATE_LIMIT_PER_MINUTE`、
  `MAX_MESSAGE_BYTES`、`MESSAGE_TTL_DAYS`；单实例 SQLite，不支持多副本。
- **升级回滚**：镜像部署换 tag 重启；源码部署重新 `make && sudo make install`
  后重启服务。数据库文件向后兼容，升级前先备份，回滚即换回旧二进制/镜像。
- **安全**：数据目录权限 0700；token 只存哈希但仍应按密钥管理客户端凭据；
  定期更新系统与 OpenSSL/SQLite 安全补丁。

## 已知限制

- 客户端库 `librelay` 目前仅支持 `http://` 连接（`https://` 直接报不支持、
  不降级）；生产环境请经可信反向代理/隧道终止 TLS，或自行在库外封装。
- 防重放的 msg_id 去重缓存为进程内实现，客户端重启后靠 ±300 秒时间窗口兜底。
- 客户端 token 未持久化，进程重启需重新注册或由应用层保存。
- 单实例 SQLite 存储，不支持多副本协调；无用户账号系统与设备撤销界面。

## 开发与测试

```bash
make          # 构建 relayd、librelay.a 与示例客户端
make test     # C 加密单测 + 25 项集成测试
make asan     # ASan/UBSan 构建并跑测试
```

CI（GitHub Actions）跑构建、集成测试、ASan/UBSan、cppcheck，
并发布 GHCR 镜像 `ghcr.io/mioyulin/relay:latest`。

## 许可证

MIT，见 [LICENSE](LICENSE)。
