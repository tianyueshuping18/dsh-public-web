# dsh-public-web

**把运行在自己电脑上的 Web 应用（这里是 DeepSeek Harness 的网页界面），原样发布成一个公网 HTTPS 地址。**

不是复制品、不是截图、不是静态壳——打开的是**你这台机器上正在跑的那个进程**，会话、文件、插件、工具全是活的。

```
浏览器（任何网络，无需 VPN / 无需装任何客户端）
   ↓  https://<机器名>.<tailnet>.ts.net/      ← Tailscale Funnel，自动签发 Let's Encrypt 证书
   ↓  http://127.0.0.1:61640                  ← 认证反代（本项目）
   ↓     ① 密码门：没输对密码只看得到登录页
   ↓     ② Host/Origin 改写 + 离线签 dsh-auth cookie
   ↓  http://127.0.0.1:61634                  ← DSH 桌面宿主内嵌的 Web 服务
```

---

## 为什么不能用 GitHub Pages

GitHub Pages 只发静态文件：没有 Node 进程、没有 WebSocket、没有 `/api` 后端。

DSH 的「引擎」在本机。页面上的**新会话、插件列表、工作区、消息流**全是实时数据，静态托管给不了。
所以这里做的不是「把网页搬上去」，而是**把活的进程露出公网**。

两条路的区别一句话讲清：

| 方案 | 适合什么 | 代价 |
|---|---|---|
| GitHub Pages | 纯展示页、文档、游戏（无后端） | 零成本，但没有后端 |
| 隧道 + 反代（本项目） | 需要真后端的应用 | 宿主机器必须开着 |

### 三条路径怎么选

| 路径 | 一句话 | 什么时候用 |
|---|---|---|
| **A. GitHub Pages** | 静态文件托管，全球 CDN | 作品集、文档、单文件游戏、纯展示页 |
| **B. 隧道 + 反代**（本项目） | 把本机正在跑的进程露出公网 HTTPS | 要后端、要实时、要私有数据、要真认证 |
| **C. Cloudflare Quick Tunnel** | `cloudflared tunnel --url http://127.0.0.1:PORT` | 临时给朋友看几分钟，域名随机、随进程生死 |

> **内容会不会变？** 不变 → A。
> **背后有没有一个在跑的进程？** 有 → B。
> **只是让人看一眼，十分钟后就撤？** → C。

B 相对 A 的六个真实优势：

1. **能跑真东西**——进程、数据库、文件系统、模型调用，Pages 一行都托不住。
2. **服务端认证**——Pages 的「密码页」是前端 JS 判断，改 JS 就破；B 的门在反代层，密码不对连 HTML 都不给。
3. **零部署**——改完文件刷新即最新，没有 build、没有 CI。
4. **数据不出本机**——会话、文件、密钥全在本机硬盘。
5. **一份代码多站点**——443 / 8443 / 10000 三个端口各挂一个应用。
6. **域名永不变**——tailnet DNSName 固定，不像 quick tunnel 每次重开就换。

代价也说清楚：电脑必须开机、上行带宽是天花板、域名长、本机是单点。

---

## 密码门

公网地址一旦泄露，谁都能进——所以反代在最前面加了一道密码门，**而且是每次刷新都要重新验证的那种**。

### 为什么不是「登录一次管 30 天」

一次性会话比长期 cookie 更难被利用：拿到你浏览器 cookie 的人只能拿到一个 12 小时的 API 通道，**拿不到页面本身**。
页面内容每次都要密码才出得来。

### 三条路分开走

| 请求类型 | 凭什么过 | 生命周期 |
|---|---|---|
| **页面导航**（HTML） | 一次性 nav token（`/?s=<token>`） | 用一次即废 |
| **`/api` 与 WebSocket** | `dsh-key` cookie（12 小时） | 让已打开的页面继续可用 |
| **静态资源**（`/assets`、favicon、manifest） | 直接放行 | 公开前端代码，不含数据 |

流程：

1. 打开/刷新 → 没有 nav token → 登录页（401）
2. `POST /__gate` 校验密码（`timingSafeEqual`）→ 种 `dsh-key` + 303 到 `/?s=<一次性 token>`
3. 该 token 消费掉 → 返回 DSH 页面；地址栏回到干净的 `/`
4. **刷新 → URL 里没有 token → 立刻回登录页**
5. 页面内的前端继续跑：`/assets` 放行、`/api` 和 WS 用 `dsh-key` 通行

- **改密码 = 立刻让所有已发 `dsh-key` 失效**（HMAC 的 key 就是密码本身）；
- 同一 IP 连错 6 次锁 60 秒；**全局限流**：所有 IP 合计连错 8 次整体冷却，60s → 120s → … → 1h；
- 失败固定加 400ms 尾巴；
- 可选 IP 白名单 `DSH_PUBLIC_ALLOW="1.2.3.,100.64."`；
- 未通过时 WebSocket 直接 destroy。

**密码只存在本机**：`%USERPROFILE%\.dsh\.publish-password`（或环境变量 `DSH_PUBLIC_PASSWORD`）。
本仓库不含任何密码，`src/` 里也没有默认值——没有密码文件时密码门自动关闭。

```powershell
# 设置/轮换密码（写入本机文件，代理会重启生效）
powershell -ExecutionPolicy Bypass -File src\start-dsh-public.ps1 -Password '你的密码'
# 关闭密码门
... -NoPassword
```

自测脚本：

- `gate-test2.mjs` —— HTTP 层全流程：未登录 401 → 密码 303+token → 页面 200 → **刷新 401** → token 复用 401 → api 非 401 → 静态放行。
- `cdp-gate-test2.mjs` —— 真浏览器（headless Edge + CDP）验证「输密码能进」。

## 三道门，和怎么破

DSH 的 Web 服务不是「监听 0.0.0.0 就完事」，它有三层防护，值得记下来——任何要做「本地应用公网化」的人都会撞上同样的问题。

### 1. 401 门：进程级 launch token

`GET /` 不带 cookie 一律返回 401。唯一入口是 `?token=<launchToken>`：

- token 每个进程随机生成（32 字节），**只存在内存里**，重启就换；
- 只有 `GET /` + 单个 token + authority 合法，才 `303 → ./` 并种下会话 cookie；
- 拿不到 token 就拿不到 cookie。

### 2. Host / Origin 围栏

`/api` 要求：

- `Host` ∈ {loopback, 服务自己的 bind 地址, 配置里的 `trustedHosts`}
- `Sec-Fetch-Site` 不能是 `cross-site`
- `Origin` 必须和 `Host` 同 authority

公网域名进来，默认直接 403。这是防 DNS rebinding 的标准做法，不是 bug。

### 3. cookie 绑 authority

```
cookie 名 = "dsh-auth-" + base64url(sha256(authority))
cookie 值 = "v1." + base64url(JSON) + "." + base64url(HMAC-SHA256(secret, base64url(JSON)))
JSON     = { version, authority, issuedAt, expiresAt }
```

`secret` 是 32 字节，落在 `$DSH_HOME/.credentials.yaml` 的 `client-connection/browser-session` 记录里。

### 反代做的事

不改 DSH 一行代码，全部在代理层完成：

1. `Host` 改写成 `127.0.0.1:61634`，`Origin` 同步改写，删掉 `Sec-Fetch-Site`；
2. 用本机 secret **离线签一枚该 authority 的 cookie**，注入到每个响应里；
3. 转发 WebSocket upgrade；
4. 可选：URL 上带 `?k=<口令>` 才放行，通过后种 30 天闸门 cookie。

---

## 用法

### 前置

- 本机已有能通过 `127.0.0.1` 访问的 Web 应用（这里是 DSH 桌面版，默认 61634）；
- [Tailscale](https://tailscale.com/) 已登录，且 tailnet 允许 Funnel（管理员开一次）。

### 起

```powershell
# 起反代（隐藏窗口）+ 配 Funnel，打印公网地址
powershell -ExecutionPolicy Bypass -File src\start-dsh-public.ps1

# 带访问码
powershell -ExecutionPolicy Bypass -File src\start-dsh-public.ps1 -AccessKey 你的口令

# 状态
powershell -ExecutionPolicy Bypass -File src\start-dsh-public.ps1 -Status

# 停
powershell -ExecutionPolicy Bypass -File src\start-dsh-public.ps1 -Stop
```

### 可选：不开 Funnel，走 Cloudflare 临时隧道

```powershell
cloudflared tunnel --url http://127.0.0.1:61640
```

会拿到一个 `https://xxx.trycloudflare.com` 的临时域名（每次重开都变）。适合临时演示。

---

## 踩过的坑（全都是实测撞出来的）

| 坑 | 现象 | 原因 | 解法 |
|---|---|---|---|
| cookie 名带不带端口 | 签名看着对，但一直 401 | 跑的是 `app.asar` 原版（cookie 名含端口），而 `app/` 目录那份被改过（去端口） | 用完整 authority `127.0.0.1:61634` 算 sha256；24 组矩阵测试才锁定 |
| `http.request` 忘了 `end()` | 页面能开，右下角一直「重新连接中」 | Node 的 `http.request` 只有 `end()` 才真正发包；HTTP 分支有 `pipe()` 兜住，WebSocket 分支没有 | upgrade 分支显式 `up.end()` |
| `appendHeader` 在 `writeHead` 之后 | 进程抛 `ERR_HTTP_HEADERS_SENT` 崩掉 | set-cookie 必须在 `writeHead` 前组装 | 先拼好 headers 数组再 `writeHead` |
| 隐藏窗口启动即崩 | 进程起来、监听成功、秒退 | `wscript //B` 拉起时 stdout 句柄无效，`process.stdout.write` 抛未捕获异常 | 探测 `HAS_CONSOLE`，写日志双 try/catch，加全局 `uncaughtException` |
| 计划任务建不了 | `Access is denied` | 根目录的任务要管理员 | `Register-ScheduledTask -User <你> -RunLevel Limited`（用户级，不需要提权） |
| DSH 的 pwsh 子进程会被回收 | 手动起的进程活不过一次命令 | 跑在 Windows Job 对象里 | 用计划任务或 `wscript //B` 脱离 Job |
| 手写 WS 握手被 400 | 以为服务端坏了 | `Sec-WebSocket-Key` 必须是 16 随机字节的标准 base64 | 用 `randomBytes(16).toString('base64')` |

---

## 文件

| 文件 | 作用 |
|---|---|
| `src/dsh-public-proxy.mjs` | 认证反代本体：改写 Host/Origin、离线签 cookie、转发 HTTP + WebSocket、可选访问码 |
| `src/start-dsh-public.ps1` | 一键启停：用户级计划任务 + 隐藏窗口 + Tailscale Funnel |
| `src/ws-diag.mjs` | WebSocket 握手诊断：逐字节打印响应，直接定位 401 / 403 / 1006 |
| `src/cookie-probe.mjs` | 离线签发 cookie 并验证，用来判断「是签名错还是别的门挡着」 |
| `src/cookie-matrix.mjs` | 变体矩阵（authority 写法 × secret 形式 × 有效期），一次测清 |
| `src/cdp-verify.mjs` | headless 浏览器 + CDP 验证渲染（可选） |
| `src/gate-test.mjs` | 密码门全流程自测（本地 + 公网） |

## 安全

- 默认**无口令**：域名一旦泄露，谁都能进，等于进这台机器。要收口就用 `-AccessKey`。
- `dsh-auth-*` cookie 有效期 30 天，绑 authority；换机器或换 `DSH_HOME` 就失效。
- 反代只监听 `127.0.0.1`，不对外开端口；公网入口只有 Funnel 一个。
- 本仓库**不含任何密钥**。secret 从本机 `.credentials.yaml` 读取，token 走环境变量。

## 已知限制

- 宿主机必须开机、目标应用必须运行；关机就 502。
- Tailscale Funnel 的域名固定在 tailnet 下（`*.ts.net`），换自定义域名要用 Cloudflare Tunnel 或自己的反代。
- 单机单实例：一个反代对应一个上游端口。
