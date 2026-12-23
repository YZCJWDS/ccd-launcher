# CCD launcher（CCD 启动器）

**简体中文 | [English](README.md)**

**v1.7.0（本地实施目标）**：协议兼容由 CLI、GUI、CCD-Admin 共用的 `internal/protocol` 解析器负责。当前仅本地实施，未提交、未发布、未部署。

已初始化的 v1.6.2 或 v1.6.5 可直接升级：`ccd update --check` 确认目标 v1.6.6，在没有活动 CCD 会话时执行 `ccd update`，再用 `ccd -version` 和 `ccd -v` 核对。无需中间版本、重装官方组件或重新登录。保留原有 GUI 与 CLI 的链接。

**更新自愿。** 普通启动只检查和提示，`ccd update --check` 只检查，不安装。决定替换启动器时再执行 `ccd update`。这些操作不会升级或降级官方客户端。v1.6.2 的 `update --plan` 可能触发自更新，不能用来预览。

一个轻量、跨平台的启动器，用于启动 **官方** CC Desk Tunnel 终端客户端（`ccdt`）。本项目不会修改、重新打包或重新实现任何官方组件。

内置清单只作离线引导；在线更新使用带独立 purpose、Ed25519 签名和单调 sequence 的单文件 `compat.bundle`。未知或已撤销版本拒绝启动，协议识别不代表允许安装。

启动器只负责以下三件事：

1. **管理 SSH 转发**：每个本地端口只维护一个转发实例，供命令行和图形界面共用；始终验证 SSH 主机密钥、固定 TLS 证书指纹，并在终止任何进程前验证其归属。
2. **启动官方客户端**：使用结构化参数启动客户端，并先检查客户端将要使用的端点是否为本启动器已验证的回环转发。
3. **版本管理**：为启动器执行带签名的自更新，并使用带签名的兼容性清单，选择与服务器实际报告协议相匹配的官方客户端版本。

启动器不读取、存储或传输服务令牌或 Claude OAuth 凭据；不发送模型请求，也不升级服务器。设备隧道密钥由本机系统 `ssh-keygen` 生成且不会离开设备；激活码推导的一次性私钥只在 SSH 注册连接期间存在，随后立即删除。

## 公开版首次安装

两端提供同一批 12 个附件（包含 `compat.bundle`）。**公开 Release 不包含完整离线安装包、官方客户端、部署参数或 CCD-Admin 管理安装包。** 首次升级脚本仅供已有安装升级，新设备不运行该脚本。

1. 把 11 个附件按原名下载到一个空目录，排除平台自动生成的源码压缩包。使用独立可信的 v1.6.6 源码和 Python 3.10+、`cryptography`、Go 工具链，在源码根目录执行 `python -B packaging/release.py verify --dir <下载目录>`，核验两份 Ed25519 签名和全部签名摘要。确认 `BUILD_MODE` 为 `public`，`BUILD_COMMIT` 与可信版本标签对应的提交一致。任何不符都不要运行。
2. Windows x64：把 `ccd-1.6.6-windows-amd64.exe` 复制到新目录，命名为 `CCD.exe`。可选的 `ccd-gui-1.6.6-windows-amd64.exe` 放在同一目录，命名为 `CCD-GUI.exe`。在该目录的 PowerShell 中运行 `.\CCD.exe -version`。
3. Ubuntu：用 `uname -m` 确认架构。`x86_64` 选 `ccd-1.6.6-linux-amd64`，`aarch64` 选 `ccd-1.6.6-linux-arm64`。将所选文件安装为 `~/.local/bin/ccd`（权限 0755），运行 `~/.local/bin/ccd -version`。
4. 准备 OpenSSH 客户端和与服务端协议匹配的官方 `ccdt`。通过可信渠道向管理员获取 SSH 地址、主机公钥和 TLS 指纹；核实主机公钥后加入 `~/.ssh/known_hosts`。运行 `.\CCD.exe` 或 `~/.local/bin/ccd`，按向导设置。未启用自助注册或没有激活码时选择方式 2（手动公钥授权）。激活码只在提示符下输入，登录由官方客户端完成。

完整私有离线包由部署负责人另行提供。启动器自更新使用签名摘要和本平台二进制，无需完整离线包。
公开版默认使用 Gitee。需要 GitHub 备用源时，在已有 `~/.ccd/config.json` 中把 `launcher_repo` 设为 `YZCJWDS/ccd-launcher`，保留其他字段。双源配置下，一个平台的版本查询失败时仍可查询另一平台。验签失败会停止更新。

## 构建

发布构建和离线包构建显式区分模式。公开模式不打开任何部署配置文件，即使 `packaging/deploy.local.env` 存在也一样。私有模式必须同时显式指定 `--mode private` 与 `--deploy-env`；其默认值支持自动连接 VPS 和新设备激活码注册。

```bash
python -B packaging/release.py build --version 1.6.6 --mode public
python -B packaging/release.py build --version 1.6.6 --mode private --deploy-env packaging/deploy.local.env
python -B packaging/build_packages.py --launcher-version 1.6.6 --mode public
python -B packaging/build_packages.py --launcher-version 1.6.6 --mode private --deploy-env packaging/deploy.local.env
```

输出目录按模式隔离：`dist-public-*`、`release-public-*`、`packages-public-*` 与对应的 `private` 目录。公开发布闸门检查最终签名二进制中的构建模式和部署链接值；打包闸门从最终 ZIP/TAR 附件提取启动器并进行同样检查。私有产物会被公开发布闸门拒绝。

v1.6.6 起公开构建不读取部署文件。旧工具会自动读取本地部署文件，历史源码默认构建的脱敏结果不能证明实际历史 Release 附件无部署参数。旧附件只能用 `release.py verify --dir <原目录>` 验签，不能通过新的公开发布闸门重新上传。

已初始化设备切换公开构建后继续使用原配置、设备密钥、SSH 主机信任和 TLS 指纹，无须重新激活或登录。同版本 `ccd update` 按设计不替换；同版本私有转公开需离线替换程序文件，后续更高版本走签名更新。私有离线包无需与公开二进制逐字节一致。

`release.py build` 要求干净的已提交源码树和准确指向 `HEAD` 的版本标签。发布前的本地开发打包使用 `build_packages.py`，并显式选择模式。

如果 `main.go` 中的版本与 `--version` 不一致、签名密钥与编译进 `signing.go` 的公钥不匹配，或最终待发布附件不符合公开模式，构建或发布校验将被拒绝。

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
| `ccd -activate` | 凭激活码注册本设备（CCD-Admin 5) 签发）；激活码在提示符下输入，不作为参数 |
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

## 激活码自助注册（可选，需管理员另行启用）

CCD-Admin 新增 5)–9)：签发 16 位激活码（1 小时 / 24 小时 / 7 天 / 永久）、查看与撤销激活码，以及启用和回滚服务端组件。新设备在向导中输入激活码（或运行 `ccd -activate`）即自行注册，管理电脑此时不需要在线。

* 激活码**就是**一把带到期时间、只能执行注册脚本的 SSH 公钥。设备在本地把激活码推导成一次性私钥，登录服务器上专用的注册账户，走现有的 SSH 端口：没有常驻服务、数据库或新端口。
* 每个激活码只注册一台设备；有效期只限制注册。设备激活后一直可用，直到在 CCD-Admin 3) 中撤销；激活码过期、被撤销或已使用都不影响已激活的设备。
* 服务端组件只在管理员于 CCD-Admin 8) 中输入确认词后安装：一个专用账户、`sshd_config` 末尾一个只作用于该账户的 `Match` 块、一条只放行注册脚本的 sudoers 规则，以及注册脚本本身。该账户没有 shell、SFTP、SCP 和任何端口转发。
* **已有设备不需要任何改动。** 隧道账户、其 `Match` 块、其 `authorized_keys` 里已有的行和 `permitopen` 限制保持原样；已发布的 v1.6.5 启动器照常建立隧道（已在真实 sshd 上验证），原有「手动公钥授权」方式保留。9) 只移除 8) 新增的内容，已授权设备全部保留。
* 需要 OpenSSH ≥ 7.7。尚未在任何生产服务器上启用。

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

v1.6.6 内置 `packaging/compat.json`，与 `compat-2026.12.15` 的清单均为 v4。0.3.27、0.3.28、0.3.29、0.3.30 分别使用协议 33、34、35、36。每次加载缓存都会验签。仅更高版本的有效缓存优先，同版或旧版不覆盖内置清单。

启动时无法精确识别客户端版本，才限时查询独立签名清单，比较两端已验签的清单版本号。无法确认时报告 `unknown` 并停止；协议不匹配时也停止。GUI 按自身内置客户端核验。安装审批不影响已安装且协议匹配的客户端启动。端点与指纹校验保持启用。

`/health` 只报告协议编号。多个官方版本可能使用相同协议，因此启动器会按协议选择版本，不会猜测服务器的确切版本。遇到未知协议时会明确报告，且不会安装任何内容。若某个版本协议匹配，但没有同时通过测试并获准使用，启动器只会指出该版本，不会安装它。

## 发布流程

新版本须先提交全部源码并创建准确指向该提交的新标签，再从干净检出构建，用原密钥签名。禁止移动已发布标签或覆盖旧产物。标签触发的工作流仅执行只读测试。两端公开 `main` 必须包含构建提交，标签必须解析为该提交。默认仅本地预检，另获批准后才用 `--publish` 同批上传。

核验现有发行版时，在干净的 `v1.6.5` 标签检出中执行（`--dir` 指向原签名目录）：

```bash
python -B packaging/publish_release.py --version 1.6.5 --dir /path/to/release-1.6.5 --verify-only
python -B packaging/publish_compat.py --version 1.6.5 --tag compat-2026.12.15 --dir /path/to/release-1.6.5 --verify-only
```

上面的历史发布核验命令仅用于旧标签下的旧工具；当前工具会拒绝含私有参数的旧附件。v1.6.6 在干净、已提交且准确标记的新标签下构建，公开批次不传 `--package`：

```bash
python -B packaging/release.py build --version 1.6.6 --mode public
python -B packaging/release.py verify --dir release-public-1.6.6
python -B packaging/publish_release.py --version 1.6.6 --preflight-only
```

发布工具只上传该签名批次中的 11 个附件，并复核实际上传暂存副本。若后续版本计划发布归档，也必须通过完整文件清单、官方组件固定摘要、安装脚本 / 文档原文以及部署参数检查。撤下旧附件须独立批准。

该脚本支持幂等执行：已有的发布会被复用，缺少的附件会补充上传；上传失败会重试；最后会从**两个平台**重新下载每个附件，并与本地签名文件及另一平台的文件进行比对。Gitee 使用 `../secrets/gitee-token.txt`、`GITEE_TOKEN` 或 git 凭据助手提供令牌；GitHub 使用官方的 `gh auth login` 会话。脚本不会打印任何令牌。

## 仓库结构

| 路径 | 用途 |
|---|---|
| `main.go`、`args.go` | CLI、配置、首次设置、诊断 |
| `tunnel_*.go`、`platform*.go`、`proc_inspect.go` | 隧道生命周期、归属证明、探测 |
| `update.go`、`release_source.go`、`update_replace*.go`、`signing.go` | 启动器自更新、Gitee/GitHub 来源、签名、原子替换 |
| `compat.go` | 官方客户端兼容性清单及 `update --client` |
| `activation.go`、`internal/activation/` | 激活码：生成与密钥推导、注册请求及其唯一的一次 SSH 连接 |
| `config.go` | 保留未知字段的原子配置写入 |
| `deploy.go` | 构建时部署默认值（公开构建中为空） |
| `packaging/` | 发布工具（`release.py`、`gitee_release.py`、首次升级模板）、离线打包工具、安装/验证脚本 |
| `cmd/ccdgui/`、`cmd/ccdadmin/` | Windows GUI 包装器；设备授权管理器（设备密钥、激活码、自助注册的启用与回滚） |
| `.github/workflows/release.yml` | 只读测试，不签名、不发布 |

## 安全约束

* 不开放公共端口；不创建 HTTP/HTTPS/WebSocket 反向代理。
* 只接受回环监听；发现外部进程占用时只会报告，绝不结束该进程。
* 始终验证 SSH 主机密钥和服务器 TLS 指纹，不会自动接受。
* 不使用 `killall ssh`，也不按端口或 PID 文件结束进程：只有在进程身份和归属均得到证明后才会终止进程。
* 不会修改官方客户端或服务器，也不会自动升级它们。
* 启动器绝不发送模型请求。
* 自助注册只由管理员在 CCD-Admin 中输入确认词后才安装到服务器；它不触碰隧道账户、其中已有的设备授权行和任何端口、防火墙设置。注册连接同样始终校验 SSH 主机密钥。

## 已知限制

* 自更新产物仅适用于 `windows/amd64`、`linux/amd64` 和 `linux/arm64`；其他平台请使用离线安装程序。
* CLI 指向桌面内置 `ccdt` 时只更新桌面包，保留 Ubuntu 符号链接，不另装独立 CLI。
* `/health` 只提供协议编号，无法据此推断服务器的确切版本。
* 暂不支持 macOS 作为启动器运行平台。
