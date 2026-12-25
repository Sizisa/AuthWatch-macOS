<p align="center">
  <img src="Resources/AppIcon.png" width="128" height="128" alt="AuthWatch Icon" />
</p>

<h1 align="center">AuthWatch</h1>

<p align="center">
  看清 macOS 管理员授权弹窗背后的真相：谁在请求、想干什么、值不值得放行。
</p>

<p align="center">
  macOS 15+ · Swift 原生菜单栏应用 · 零第三方依赖 · 可选 AI 辅助研判
</p>

---

## 为什么做这个工具

用 macOS 的时候，你一定遇到过这种瞬间：屏幕上突然跳出一个管理员授权弹窗，让你输入密码或按 Touch ID。弹窗里往往只有一句含糊的提示，或者只写着 `osascript`、`sfltool` 这类系统工具的名字。

你根本不知道：
- **到底是谁触发了它？** 是你刚才点的软件，还是某个后台进程？
- **它拿到权限后打算做什么？** 只是查一下配置，还是在改系统文件、装后台常驻服务？
- **这次授权到底安不安全？** 点允许不放心，点取消又怕把正常流程打断。

**AuthWatch** 就是为了解决这个痛点而开发的。它安静地待在菜单栏里，一旦系统出现管理员授权请求，就会立刻把**真实来源、调用链、签名身份和具体命令**拆解给你看，并结合本地规则与可选的 **AI 风险分析**，帮你用几秒钟做出有把握的判断。

## 界面预览

### 系统授权弹窗旁实时提示 & AI 解读
当系统弹出管理员密码验证窗口时，AuthWatch 浮窗会自动贴靠在一旁，不抢占键盘焦点，实时展示真实发起者、脱敏命令、风险判定与可选 AI 解读：

<p align="center">
  <img src="Resources/screenshots/prompt-side-by-side.png" width="760" alt="系统授权密码弹窗与 AuthWatch 实时浮窗同框效果" />
</p>

### 授权历史与审计详情
按时间、风险或应用检索历史授权记录，回看命令参数、来源归属与授权结果：

<p align="center">
  <img src="Resources/screenshots/history.png" width="760" alt="授权历史记录与详情" />
</p>

### 偏好设置与 AI 配置
支持自定义历史保留期限、低风险只读记忆以及任意 OpenAI 兼容接口（云端或本地模型均可）：

<p align="center">
  <img src="Resources/screenshots/settings.png" width="760" alt="偏好设置与 AI 配置" />
</p>

## 核心特性

- **揪出真正的发起者**
  通过关联 macOS 的 `authd`、`tccd` 日志与实时进程信息，区分直接请求进程（如 `osascript`）、父子进程链以及系统认定的责任应用，同时核验可执行文件的 Apple 签名与开发者身份。
- **看懂它想干什么**
  尽可能在第一时间捕获真实可执行路径、完整参数与本地脚本快照（静态只读，绝不执行），让你在按下 Touch ID 之前看清具体操作内容。
- **本地规则优先，毫秒级响应**
  内置静态规则引擎，本地离线即可识别常见只读查询与高危操作，浮窗直接出现在系统授权弹窗旁且不抢占键盘焦点，不打断你正常的输入体验。
- **可选 AI 辅助判断**
  遇到看不懂的复杂命令或未知来源时，可接入任意 OpenAI 兼容接口（如 OpenAI、DeepSeek、硅基流动，或本地运行的 Ollama / LM Studio）。AI 会结合脱敏后的上下文给出通俗易懂的意图解释、潜在影响和授权建议，且 **AI 不能降低本地规则已判定的风险等级**。
- **完整审计历史与低风险降噪**
  所有授权记录保存在本地 SQLite 数据库中（默认保留 30 天），事后可按应用、风险等级和命令随时回查。对于已核验签名的低风险重复操作，也支持按严格匹配条件记住，减少打扰。

## 快速开始

### 方式一：直接下载（推荐）

前往 [Releases](https://github.com/Sizisa/AuthWatch-macOS/releases) 页面下载最新版本的 `AuthWatch-*-macos-universal.zip`（支持 Apple Silicon 与 Intel，需 macOS 15 及以上）：

1. 解压并将 `AuthWatch.app` 拖入 `/Applications`；
2. 由于当前使用临时签名（未经过 Apple Developer 公证），首次打开若被 macOS 拦截，在终端运行一次以下命令解除隔离属性即可：

```sh
xattr -dr com.apple.quarantine /Applications/AuthWatch.app
open /Applications/AuthWatch.app
```

### 方式二：从源码编译

开发环境需要 **macOS 15+**、**Swift 6** 与完整 **Xcode**（纯系统框架，无第三方依赖）：

```sh
# 克隆仓库
git clone https://github.com/Sizisa/AuthWatch-macOS.git
cd AuthWatch-macOS

# 直接编译并安装到 /Applications
make install
open /Applications/AuthWatch.app
```

如果只想先在本地试跑而不安装到应用程序目录：

```sh
make app
open .build/AuthWatch.app
```

### 日常使用

- 首次启动会自动打开历史记录窗口；关闭窗口后应用会继续在后台监听，点击菜单栏盾牌图标可随时重新打开历史或设置，点击「退出」即可结束监听。
- 菜单栏盾牌显示感叹号时，说明日志监听出现异常或降级，可在设置中查看最近监控状态。
- 如需开启登录自动启动，请确保应用已安装在 `/Applications` 等固定目录中。

### 配置可选 AI 分析

AI 功能默认关闭，不会在未经允许的情况下向外发送任何数据。如需启用：

1. 打开 AuthWatch **设置**；
2. 填入带版本路径的 OpenAI 兼容 **Base URL**（仅允许 HTTPS 或本机 HTTP）以及可选的 API Key；
3. 应用会自动拉取该地址下的 `/models` 列表，选择模型并测试连接后即可启用。

停用 AI 时本地密钥会被保留，也可以随时点击「移除本地密钥」彻底清除。

## 隐私与安全边界

AuthWatch 是一款安全辅助工具，设计上尽量保持透明和克制：

- **绝不触碰密码与指纹**：所有批准、取消、密码和 Touch ID 验证均由 macOS 原生授权机制完成，AuthWatch 不会拦截、读取或代为操作。
- **数据留在本地**：历史记录存储在 `~/Library/Application Support/AuthWatch/history.sqlite`，API Key 分服务地址存放在同目录下的 `Keys/` 中（权限 `0700` / `0600`）。
- **外发前严格脱敏**：历史持久化、复制命令以及发送给 AI 的上下文均经过分层脱敏（隐藏密码、密钥、令牌、凭据及敏感环境变量，并将个人路径归一化为 `~/...`）；脚本正文默认仅本地检查，不随日志落库，也不主动外发。
- **已知监控边界**：当前版本以普通用户权限运行，默认聚焦 `system.privilege.admin`。终端内的 `sudo`（PAM 路径）以及其他专用 Right（如 `com.apple.ServiceManagement.blesshelper`、`system.install.*`、`system.preferences.*` 等）暂不在默认监听范围内。**没有提示不能证明系统没有发生提权。**

## 开发与测试

```sh
# 运行常规单元测试（使用合成日志与本地进程）
make test

# 按需运行本机历史日志回放测试（仅读取，不写入应用历史）
AUTHWATCH_LOG_SAMPLE=1 make test
```

> **关于构建签名**：默认使用本机临时签名（ad-hoc），未做 Apple Developer 发行签名与公证。

## 当前进度与局限

项目目前已提供可日常运行的原生版本，核心采集、浮窗展示、签名核验、脱敏审计、SQLite 存储以及 SSE 流式 AI 分析均已实现并通过本地测试；以下边界仍在持续验证与完善中：

- 跨 UID / `setuid` / 极短生命周期进程的完整参数捕获率、系统休眠唤醒后的长时稳定性；
- 系统安全弹窗的遮挡处理与多显示器场景下的浮窗定位；
- 仅记录本地公证票据存在性（未联机验证公证），且尚未实现授权通过后的完整执行链路追踪。

## 社区

本项目积极参与并认可 [LINUX DO 社区](https://linux.do/)。

## License

本项目采用 [MIT License](LICENSE) 开源。
