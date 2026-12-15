# CCD launcher（CCD 启动器）

**简体中文 | [English](README.md)**

**v1.6.5**：[Gitee](https://gitee.com/yzcjwds/ccd-launcher/releases/tag/v1.6.5) | [GitHub](https://github.com/YZCJWDS/ccd-launcher/releases/tag/v1.6.5)。签名覆盖的 `BUILD_COMMIT` 对应版本标签。发布不代表生产安装或验收。

Ubuntu v1.6.2 可直接升级：`ccd update --check` 确认目标 v1.6.5，在没有活动 CCD 会话时执行 `ccd update`，再用 `ccd -version` 和 `ccd -v` 核对。无需中间版本、重装官方组件或重新登录。保留原有 GUI 与 CLI 的链接。

**更新自愿。** 普通启动只检查和提示，`ccd update --check` 只检查，不安装。决定替换启动器时再执行 `ccd update`。这些操作不会升级或降级官方客户端。v1.6.2 的 `update --plan` 可能触发自更新，不能用来预览。

一个轻量、跨平台的启动器，用于启动 **官方** CC Desk Tunnel 终端客户端（`ccdt`）。本项目不会修改、重新打包或重新实现任何官方组件。

启动器只负责以下三件事：

1. **管理 SSH 转发**：每个本地端口只维护一个转发实例，供命令行和图形界面共用；始终验证 SSH 主机密钥、固定 TLS 证书指纹，并在终止任何进程前验证其归属。
2. **启动官方客户端**：使用结构化参数启动客户端，并先检查客户端将要使用的端点是否为本启动器已验证的回环转发。
3. **版本管理**：为启动器执行带签名的自更新，并使用带签名的兼容性清单，选择与服务器实际报告协议相匹配的官方客户端版本。

启动器绝不读取、存储或传输服务令牌、SSH 私钥或 Claude OAuth 凭据；绝不发送模型请求，也绝不升级服务器。

## 构建

```bash
go vet ./... && go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/CCD.exe .
GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/ccd-linux-amd64 .
GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/ccd-linux-arm64 .
```

**公开构建**不包含服务器地址、TLS 指纹或 SSH 主机密钥。**私有构建**会在链接时从未跟踪的文件注入这些配置：

```bash
cp -n packaging/deploy.local.env.example packaging/deploy.local.env   # 仅首次初始化，保留已有配置
```

如果 `main.go` 中的版本与 `--version` 不一致、签名密钥与编译进 `signing.go` 的公钥不匹配，或缺少已签名产物，`packaging/release.py` 将拒绝构建。

## 命令

| 命令 | 作用 |
|---|---|
| `ccd` | 继续此项目最近一次会话 |
| `ccd -r [--all]` | 选择此项目的一个会话 |
| `ccd new [title]` | 创建独立会话 |
| `ccd sessions [--all] [--json]` | 列出会话，不打开会话 |
| `ccd open <id>` | 根据 ID 前缀打开会话 |
| `ccd -p <dir>` | 在其他项目目录中运行 |
| `ccd -gui` | 确保隧道已建立，并启动官方桌面客户端 |
| `ccd -check` | 只读诊断（配置、客户端、端口、租约、更新） |
| `ccd -v` | 仅验证隧道和服务器 |
| `ccd -setup` / `-ssh-auth` / `-install-ccdt` / `-login` | 管理操作 |
| `ccd update --check` | 检查是否发布了更新版本的启动器（不做任何更改） |
| `ccd update` | 安装已签名的新启动器，验证失败时回滚 |
| `ccd rollback` | 恢复上次更新前保留的启动器 |
| `ccd update --client` | 安装与服务器协议匹配的官方客户端 |
| `ccd update --client --to <x.y.z>` | 安装一个指定且已批准的官方版本 |
| `ccd update --client --rollback` | 重新安装上次被替换的官方版本 |
| `ccd update --plan [--to x.y.z]` | 从 v1.6.3 起，使用现有已验证隧道只读预览 |
| `ccd update --all [--to x.y.z]` | 协调本机 GUI 与 CLI，服务端维护需管理员独立授权操作 |
| `ccd update --resume` | 重新授权并核对实际安装状态后继续 |
| `ccd update --rollback` | 核对服务端状态后，分别按原始记录回滚客户端 |

`--` 后只能跟 `--all` 和 `--json`。启动器会拒绝 `-s` / `--server`：该参数会使官方客户端连接到未经本启动器验证的服务器。

## 更新信任模型

* **优先使用 Gitee**（`gitee_repo`，默认值为 `yzcjwds/ccd-launcher`）；配置后可将 GitHub 镜像（`launcher_repo`）作为备用来源。`update_source` 用于选择优先尝试的平台。
* 两个平台发布相同的签名产物，并分别通过各自的 API 读取：Gitee 发布列表会按版本筛选（其 `/latest` 可能指向预发布版本），自动生成的标签归档不会被当作发布产物。
* 只使用**已发布且非预发布**的版本。绝不使用分支文件、草稿或预发布版本。
* 如果两个来源都可用，则选择较新的版本；较旧的镜像不会导致降级。
* 每个发布版本都会提供 `SHA256SUMS`、`SHA256SUMS.ed25519`、`compat.json` 和 `compat.json.ed25519`。启动器使用编译进程序的公钥验证 **Ed25519** 分离签名，然后才信任其中的摘要。从与二进制文件相同的服务器获取摘要，并不能证明文件的发布者身份。
* 私有签名密钥不会进入此仓库、发布产物或客户端。密钥一旦丢失，就必须生成新密钥并重新构建启动器。
* 安装采用原子方式：新二进制文件先暂存于目标文件旁，旧文件保留为 `<binary>.prev`；新文件必须成功运行并报告预期版本。健康检查失败时会恢复旧文件。
* Windows 无法覆盖正在运行的映像；启动器会将当前可执行文件重命名为 `.prev`，再将新文件移到目标位置，因此不需要辅助进程，也不需要结束任何进程。
* 交互式 CCD 会话正在运行时，更新会被拒绝；并发更新通过锁进行串行化。
* 后台检查最多每 24 小时运行一次，不会输出内容，也不会影响启动。GitHub 宕机、响应缓慢或触发速率限制，都不会改变已安装的版本。可在 `~/.ccd/config.json` 中设置 `"update_check": false` 关闭检查。

## 官方客户端兼容性清单

后续适配官方 CCDT 版本时，无需再修改常量并重新构建启动器。`compat.json` 会为每个官方版本记录：

* 版本号及其支持的**协议**；
* 官方仓库、标签及各平台归档文件；
* 每个归档文件的完整 SHA256；
* 是否经过测试，以及是否已**批准**使用；
* 所需的最低启动器版本、已知问题和升级要求。

v1.6.5 内置 `packaging/compat.json`，与 `compat-2026.12.15` 的清单均为 v4。0.3.27、0.3.28、0.3.29、0.3.30 分别使用协议 33、34、35、36。每次加载缓存都会验签。仅更高版本的有效缓存优先，同版或旧版不覆盖内置清单。

启动时无法精确识别客户端版本，才限时查询独立签名清单，比较两端已验签的清单版本号。无法确认时报告 `unknown` 并停止；协议不匹配时也停止。GUI 按自身内置客户端核验。安装审批不影响已安装且协议匹配的客户端启动。端点与指纹校验保持启用。

`/health` 只报告协议编号。多个官方版本可能使用相同协议，因此启动器会按协议选择版本，不会猜测服务器的确切版本。遇到未知协议时会明确报告，且不会安装任何内容。若某个版本协议匹配，但没有同时通过测试并获准使用，启动器只会指出该版本，不会安装它。

## 发布流程

新版本须先提交全部源码并创建准确指向该提交的新标签，再从干净检出构建，用原密钥签名。禁止移动已发布标签或覆盖旧产物。标签触发的工作流仅执行只读测试。两端公开 `main` 必须包含构建提交，标签必须解析为该提交。默认仅本地预检，另获批准后才用 `--publish` 同批上传。

核验现有发行版时，在干净的 `v1.6.5` 标签检出中执行（`--dir` 指向原签名目录）：

```bash
python -B packaging/publish_release.py --version 1.6.5 --dir /path/to/release-1.6.5 --verify-only
python -B packaging/publish_compat.py --version 1.6.5 --tag compat-2026.12.15 --dir /path/to/release-1.6.5 --verify-only
```

该脚本支持幂等执行：已有的发布会被复用，缺少的附件会补充上传；上传失败会重试；最后会从**两个平台**重新下载每个附件，并与本地签名文件及另一平台的文件进行比对。Gitee 使用 `../secrets/gitee-token.txt`、`GITEE_TOKEN` 或 git 凭据助手提供令牌；GitHub 使用官方的 `gh auth login` 会话。脚本不会打印任何令牌。

## 仓库结构

| 路径 | 用途 |
|---|---|
| `main.go`、`args.go` | CLI、配置、首次设置、诊断 |
| `tunnel_*.go`、`platform*.go`、`proc_inspect.go` | 隧道生命周期、归属证明、探测 |
| `update.go`、`release_source.go`、`update_replace*.go`、`signing.go` | 启动器自更新、Gitee/GitHub 来源、签名、原子替换 |
| `compat.go` | 官方客户端兼容性清单及 `update --client` |
| `config.go` | 保留未知字段的原子配置写入 |
| `deploy.go` | 构建时部署默认值（公开构建中为空） |
| `packaging/` | 发布工具（`release.py`、`gitee_release.py`、首次升级模板）、离线打包工具、安装/验证脚本 |
| `cmd/ccdgui/`、`cmd/ccdadmin/` | Windows GUI 包装器、设备授权管理器 |
| `.github/workflows/release.yml` | 只读测试，不签名、不发布 |

## 安全约束（自 v1.4.0 起保持不变）

* 不开放公共端口；不创建 HTTP/HTTPS/WebSocket 反向代理。
* 只接受回环监听；发现外部进程占用时只会报告，绝不结束该进程。
* 始终验证 SSH 主机密钥和服务器 TLS 指纹，不会自动接受。
* 不使用 `killall ssh`，也不按端口或 PID 文件结束进程：只有在进程身份和归属均得到证明后才会终止进程。
* 不会修改官方客户端或服务器，也不会自动升级它们。
* 启动器绝不发送模型请求。

## 已知限制

* 自更新产物仅适用于 `windows/amd64`、`linux/amd64` 和 `linux/arm64`；其他平台请使用离线安装程序。
* CLI 指向桌面内置 `ccdt` 时只更新桌面包，保留 Ubuntu 符号链接，不另装独立 CLI。
* `/health` 只提供协议编号，无法据此推断服务器的确切版本。
* 暂不支持 macOS 作为启动器运行平台。
