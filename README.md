# DeadpoolPlus — 全球多协议代理池

DeadpoolPlus 是一个多源、多协议的 SOCKS5 代理池工具，受 [Deadpool](https://github.com/thinkoaa/Deadpool) 启发并大幅增强。可从 **FOFA 空间测绘**、**公开代理池服务**、**GitHub/API 公开列表** 等多种渠道自动化采集代理，支持 **SOCKS5 / HTTP / HTTPS** 三种协议，经存活检测后汇聚成本地 SOCKS5 代理池，供 Burp Suite、Proxifier、SwitchyOmega 等工具轮询切换出口 IP。

> 🚀 **一句话：** 自动从全网搜集代理 → 多协议死/活检测 → 本地 SOCKS5 服务 → 工具接入即用

## 快速开始

### 1. 配置

复制示例配置并填入 FOFA 账号（`config.toml` 已被 `.gitignore` 忽略，不会提交密钥）：

```bash
cp config.example.toml config.toml
```

```toml
[FOFA]
switch = 'open'
email = 'your@email.com'
key = 'your-fofa-key'
```

### 2. 运行

```bash
# Linux/Mac
./DeadpoolPlus_linux_amd64

# Windows
DeadpoolPlus_windows_amd64.exe

# 指定配置文件
./DeadpoolPlus_linux_amd64 -c custom.toml
```

### 3. 接入工具

将 Burp/Proxifier/SwitchyOmega 的 SOCKS5 代理设置为 `127.0.0.1:10086`。

### 4. 运行时操作

| 操作 | 功能 |
|---|---|
| 按 `s` + 回车 | 查看代理统计（使用次数/成功率/响应时间） |
| 按回车 | 随机切换到下一个代理 IP |
| 创建 `.dump_stats` 文件 | 后台运行时触发统计输出 |
| `Ctrl+C` | 优雅退出 |

### 5. 首次运行（无 lastData.txt）

如果没有 `lastData.txt`，第一次运行程序会从零开始采集代理（耗时 1-2 分钟）。若不想等待，可从仓库直接下载 GitHub Actions 定时采集好的文件：

```bash
# 从仓库下载最新的 lastData.txt
curl -O https://raw.githubusercontent.com/Zephyr236/DeadpoolPlus/main/lastData.txt

# 启动即可秒级就绪
./DeadpoolPlus_linux_amd64
```

> 前提：仓库已配置 GitHub Actions 采集（见下方章节），手动触发后产出 `lastData.txt` 并自动提交到仓库。

---

## 代理数据流

```
┌─────────────┐   ┌──────────────┐   ┌──────────────┐
│ FOFA SOCKS5 │   │ 代理池爬取    │   │ 公开列表下载  │
│ (23条查询)  │   │ (pool/all)   │   │ (60+ GitHub) │
└──────┬──────┘   └──────┬───────┘   └──────┬───────┘
       │                  │                   │
       └──────────────────┼───────────────────┘
                          ▼
              ┌─────────────────────┐
              │ 去重 + 健康检测      │ ← HTTP msftconnecttest, 并发1000, 超时3s
              │ (四协议自动探测)     │
              └─────────┬───────────┘
                        ▼
              ┌─────────────────────┐
              │ 有效代理池           │ → lastData.txt 持久化
              └─────────┬───────────┘
                        ▼
              ┌─────────────────────┐
              │ 本地 SOCKS5 服务     │ ← 127.0.0.1:10086
              │ 随机轮询 + 统计淘汰  │
              └─────────┬───────────┘
                        ▼
                 外部工具接入
```

---

## 高纯净出口 IP

除按国家/地区分类外，还会检测**出口 IP 纯净度**，把高纯净代理单独写入 `proxies/pure`。

判定方法参考 [xykt/IPQuality](https://github.com/xykt/IPQuality) 与
[zouchenzhen/proxy-audit](https://github.com/zouchenzhen/proxy-audit)，按成本分两层：

| 层 | 来源 | 用途 |
|---|---|---|
| 粗筛 | `ip-api.com`（批量 100 条/请求，45 次/分） | 全部 IP 的 proxy / hosting / mobile 标记 |
| 复核 | `ip2location.io` 的 `is_proxy`、`scamalytics.com` 的 Fraud Score | 只查粗筛通过的少数 IP |

评分取多源最大值，与 proxy-audit 一致：

```
risk = max(ip-api 代理 85, ip-api 机房 60, ASN 机房特征 55,
           ip2location 代理 80, scamalytics Fraud Score)
```

高纯净 = **非代理 ∧ 非机房 ∧ risk < 40 ∧ 不在 IPsum 黑名单**。复核源全部失败时不做判定、不写缓存，
留给下一轮重试。

> 另接入 [IPsum](https://github.com/stamparm/ipsum) 黑名单（30+ 公开恶意
> IP 列表汇总，每日更新）：只要 IP 出现在 `levels/1.txt`，无论其它指标多干净，
> 都直接判为不纯净、不进入 `proxies/pure`。黑名单每轮现拉并用于输出前复核。
>
> **缓存有有效期**：地理位置几乎不变，可以长期缓存；但纯净度会随滥用举报、
> 名单更新、IP 重新分配而变化，所以 `purity_cache.json` 默认 **6 小时过期**，
> 过期后重新检测（`PURITY_TTL_HOURS` 环境变量可调）。

---

## 按国家/地区分类的代理文件

`--collect-only` 采集完成后，程序会查询每个代理 IP 的归属地，把有效代理按国家/地区代码写入 `proxies/` 目录，并随 CI 一起提交到仓库。

归属地查询采用**多服务并行**：`ip-api.com`（100 IP/批）、`ipwho.is`、`api.country.is`、`api.iplocation.net`、`iplocate.io` 共享一个任务队列并发认领，查到即出队，单个 IP 不会被重复请求；某服务失败或限速时，IP 自动转给其他服务或下一轮重试。实测 200 个 IP 约 4 秒完成。

```
proxies/
├── all       # 全部可用代理（总计）
├── US        # 美国
├── CN        # 中国
├── HK        # 香港
├── JP        # 日本
└── ZZ        # 归属地未知（查询失败或非公网 IP）
```

- 每行一个代理，格式 `protocol://IP:PORT`，按协议排序
- 同一 IP 的不同协议会分别保留（`socks5://`、`http://`、`https://`）
- 地区代码采用 ISO 3166-1 alpha-2（`US`、`CN`、`HK`、`JP`…），未知归入 `ZZ`
- `geo_cache.json` 缓存已查询的 IP，避免每轮重复请求；可随时删除以强制刷新
- 直接使用：

```bash
# 只要某个国家的代理
curl -O https://raw.githubusercontent.com/Zephyr236/DeadpoolPlus/main/proxies/US

# 全部代理
curl -O https://raw.githubusercontent.com/Zephyr236/DeadpoolPlus/main/proxies/all
```

> 归属地按 IP 判断，与代理实际出口国家可能存在偏差（尤其是 CDN/云主机）。各免费接口有各自的限速，程序自动分批、限速与失败重试；单个服务被限流只影响自身份额。

---

## 配置说明

```toml
[listener]
IP = '127.0.0.1'          # 监听地址
PORT = 10086              # 监听端口
userName = ''             # 认证（空=不认证）
password = ''
logLevel = 'normal'       # normal | debug

[checkSocks]
checkURL = 'http://www.msftconnecttest.com/connecttest.txt'  # 健康检测 URL
checkRspKeywords = 'Microsoft Connect Test'                   # 关键字
maxConcurrentReq = 1000   # 并发数（VPS 500-1000）
timeout = 3               # 超时秒数
maxFailCount = 3          # 连续失败 N 次淘汰

[FOFA]
switch = 'open'
email = 'your@email.com'
key = 'your-fofa-key'

# SOCKS5 查询（默认 23 条，覆盖 21 个国家）
queryStrings = [
    'protocol=="socks5" && country="JP" && banner="Method:No Authentication"',
    ...
]
resultSize = 10000

# 代理池爬取：搜索公开代理池 → /all 获取代理
poolQueryString = 'body="get all proxy from proxy pool"'
poolResultSize = 10000

# 公开列表：60+ GitHub/API 源
proxyListUrls = [
    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/refs/heads/master/socks5.txt',
    ...
]
```

---

## 代理来源

### 1. FOFA 空间测绘
按国家查询 SOCKS5 代理（`config.toml` 中默认 23 条查询，覆盖 21 个国家），单次最多 10,000 条/国。

### 2. 代理池爬取
从 FOFA 搜索公开的代理池服务（`body="get all proxy from proxy pool"`），并发请求 `/all` 接口获取已维护代理。实测 358 个池 → 2,138 个可用代理。

### 3. 公开列表下载
从 60+ 个源批量下载代理，支持三种格式，按 URL 与内容自动识别：

| 类型 | 示例 | 说明 |
|---|---|---|
| 结构化 JSON | `fineproxy.org/data/free-proxies/all.json`、geonode API、proxyscrape v4 JSON | 自带协议/存活信息，只取标注可用的协议；可按 `country=` 定向取某国 |
| 纯文本 API | `proxy-list.download`、`openproxylist.xyz`、`proxyspace.pro` | 每行 `IP:PORT` |
| GitHub 列表 | `ErcinDedeoglu/proxies`、`TuanMinPay/live-proxy` 等 | 每行 `IP:PORT` 或 `protocol://IP:PORT` |
| HTML 表格 | `89ip.cn`、`ip3366.net`、`free-proxy-list.net`、`us-proxy.org`、`sslproxies.org` | 自动成对解析 IP 列与端口列 |
| 分页站点 | `iproyal.com`（617 页）、`stormsia`（JSON）、`911proxy`（29 页）、`freeproxy.world`（862 页）、`proxydb.net`（306 页） | 逐页抓取，约 6 万条 |
| HTML 行结构 | `zdaye.com`（ul-row/proxy_ip）、`ip.ihuan.me`（混淆分页 token） | 结构化字段解析，自动跟随页面内全部分页链接 |
| 混淆/反爬 | `my-proxy.com`（ip:port#CC）、`hide.mn` | 内置解码器，无需浏览器 |

### 深度报告来源

`data-sources-report` 调研过的源已逐一验证并接入：mzyui/proxy-list（108,908 行）、IPLocate 按协议拆分、Proxmint（CC BY 4.0）、Thordata（MIT）、gproxynet、Databay 按国家、FusionProxies、maximilianfeix、proxy-free，以及 **Dahono 免费 API**（5,212 存活，自带 uptime/延迟，支持分页）。

### 混淆与反爬的处理方式

| 站点 | 机制 | 处理 |
|---|---|---|
| ~~spys.one~~ | 端口 XOR 混淆（解码器已实现） | **已从配置移除**：官方条款仅允许使用其 TXT 入口、禁止自动解析 HTML |
| my-proxy.com | `ip:port#国家` 纯文本 | 直接解析 |
| hide.mn | 直连受限，需正常会话 | 带 Cookie 会话抓取 |
| zdaye.com | 阿里云 WAF 按来源 IP 封禁 | 直连失败自动经已测活代理重试 |

以上均先确认 robots.txt 允许抓取；有官方接口的优先走官方接口，未做验证码破解或恶意绕过。

### 反爬站点的绕过

部分站点按**来源 IP** 封禁（如 zdaye.com 的阿里云 WAF 对机房 IP 返回 405）。这类源直连失败时，`fetchViaFallbackProxy` 会自动改用**已测活的代理**重试；有效池为空时（CI 全量重建刚开始）回退到上次的 `lastData.txt`。只有拿不到合格响应才放弃。

无协议前缀的 IP:PORT 自动生成协议变体，由健康检测筛选。所有条目都会经过格式与协议校验：**只接受 `socks5://`、`http://`、`https://`**，`socks4`/`vless`/`trojan`/订阅链接等一律丢弃。

### 4. 本地文件
`lastData.txt` 每行一个代理（`protocol://IP:PORT` 或 `IP:PORT`），随程序启动自动加载。

---

## 质量优先的检测流程

为了在几十万条鱼龙混杂的免费代理里筛出"真正能用"的，`CheckProxy` 采用两阶段检测：

1. **协议握手探测**（约 1.2s 超时）：对裸 `IP:PORT` 并发尝试 SOCKS5 / SOCKS4 / HTTP / HTTPS 握手，只把握手成功的协议变体交给下一阶段。免费列表常把一个 IP 标成 4 种协议，实际只有 1 种能连，这一步能砍掉大量无效变体。
2. **完整存活检测**：用通过探测的变体访问检测 URL，校验响应关键字。

结构化源（fineproxy / geonode）自带存活率与延迟：**存活率 < 30% 或延迟 > 3s 的条目直接丢弃**，不再浪费检测配额。

> 效果：60 个文本源共约 26.6 万行，去重后仅 10.9 万个唯一端点（重复率约 59%）。继续加源收益递减，提升质量的关键在"结构化源 + 存活率过滤 + 握手探测"。

---

## 多协议支持

DeadpoolPlus 支持三种上游代理协议（暂不支持 SOCKS4）：

| 协议 | 拨号方式 | 备注 |
|---|---|---|
| SOCKS5 | `golang.org/x/net/proxy.SOCKS5()` | 标准实现 |
| HTTP | HTTP CONNECT 隧道 | 明文代理 |
| HTTPS | TLS + HTTP CONNECT | 加密代理 |

**智能协议探测：** 当代理来源只提供 IP:PORT 而无协议信息时，自动生成 `socks5://`、`http://`、`https://` 变体，由健康检测筛选有效协议。不同协议的同 IP:PORT 视为不同代理。

> 未实现的协议在采集与检测阶段都会被过滤，避免出现"检测通过但无法使用"的假活代理。

---

## 统计面板

按 `s` + 回车查看实时统计：

```
==========================================================================================
  Proxy Stats (total: 24)
==========================================================================================
  ADDR                        USES     OK   FAIL    RATE   AVG(ms) STREAK
--------------------------------------------------------------------------------
  http://103.183.13.94:8080     16     16      0  100.0%     416ms     0
  socks5://174.138.16.218:1080  14     14      0  100.0%     539ms     0
  socks4://193.43.159.161:1080  12     10      2   83.3%    1780ms     0
  socks5://149.28.22.132:1080   12     12      0  100.0%     799ms     0
==========================================================================================
```

- ADDR 列直接显示协议前缀，一眼区分代理类型
- 按使用次数降序排列
- 颜色标记：绿色正常 / 黄色警告 / 红色异常
- 连续失败达到阈值自动淘汰

---

## 快速启动模式

如果有 `lastData.txt`（上次运行保存的有效代理），程序会**直接加载并立即启动 SOCKS5 服务**，FOFA 采集和新代理检测在后台异步进行。

```
# 首次运行（无 lastData.txt）
./deadpoolplus                    # 采集 → 检测 → 启动服务（等待 ~1-2 分钟）

# 后续运行（有 lastData.txt）
./deadpoolplus                    # 秒级启动！后台自动补充新代理
```

---

## 命令行参数

| 参数 | 说明 |
|---|---|
| `-c, --config <path>` | 指定配置文件路径（默认 config.toml） |
| `-l, --lastdata <path>` | 指定 lastdata 文件路径 |
| `--collect-only` | 仅采集+检测代理后退出，不启动 SOCKS5 服务（适用于定时任务） |
| `-h, --help` | 显示帮助信息 |

```bash
# CI/定时任务模式：采完即退
./deadpoolplus --collect-only
```

---

## 矩阵并行检测

CI 把采集拆成三段，检测按 4 个分片并行跑，总耗时约为单进程的 1/4：

| 阶段 | 命令 | 作用 |
|---|---|---|
| collect | `--shard collect` | 只采集候选，写 `candidates.txt` |
| check ×4 | `--shard check` + `SHARD_INDEX/SHARD_TOTAL` | 每个分片检测 `index%total==shard` 的候选 |
| merge | `--shard merge` | 合并去重、按地区分类、提交 |

```bash
SHARD_INDEX=0 SHARD_TOTAL=4 ./deadpool -c config.toml --shard check \
  --candidates candidates.txt --shard-out shard_0.txt
```

---

## GitHub Actions 定时采集

项目已内置 CI 工作流 `.github/workflows/collect-proxies.yml`。

> **当前配置为仅手动触发**：`schedule` 已注释，不会自动运行。需要定时采集时，在 workflow 中取消 `schedule` 两行的注释即可。

每次运行都是**全量重建**：只写入本轮检测存活的代理（按协议排序输出，diff 稳定），不会把已死代理永久留在文件里。

**部署步骤：**
1. Fork/Import 本仓库（**设为 Private**）
2. Settings → Actions → General → 勾选 Read and write permissions
3. Settings → Secrets → Actions → 添加 `FOFA_KEY`（CI 会把它注入到 `config.example.toml` 的 `your-fofa-key` 占位符）
4. 在 Actions 标签页手动点击 Run workflow 触发（当前未启用定时执行）

---

## 编译

```bash
# 单平台
go build -ldflags="-s -w" -o deadpoolplus .

# 多平台（build/ 被 .gitignore 忽略，二进制请走 Releases 分发）
GOOS=linux   GOARCH=amd64 go build -ldflags="-s -w" -o build/DeadpoolPlus_linux_amd64 .
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o build/DeadpoolPlus_windows_amd64.exe .
GOOS=darwin  GOARCH=amd64 go build -ldflags="-s -w" -o build/DeadpoolPlus_darwin_amd64 .
GOOS=darwin  GOARCH=arm64 go build -ldflags="-s -w" -o build/DeadpoolPlus_darwin_arm64 .
```

---

## 致谢

- [Deadpool](https://github.com/thinkoaa/Deadpool) — 原作者 [thinkoaa](https://github.com/thinkoaa)，本项目在此基础上发展而来
- [go-socks5](https://github.com/armon/go-socks5) — SOCKS5 协议实现
- [go-toml](https://github.com/pelletier/go-toml) — TOML 解析

---

## 免责声明

本工具仅面向**合法授权**的企业安全建设行为。使用者应确保行为符合当地法律法规并已取得足够授权。
