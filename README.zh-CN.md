# ssh-mcp-node

[English](README.md) · [配置示例](config.example.toml) · [依赖许可与来源](THIRD_PARTY.md)

基于官方 TypeScript MCP SDK 和 `ssh2` 的独立 **stdio MCP 服务**，支持 SSH 命令、持久会话和 SFTP 文件传输。客户端只能选择运维人员预先配置的主机，不能在调用时改写目标地址、登录账号、密钥或传输目录。

首次接入建议用**专用低权限账户**，保留 `readOnly = true`。可写配置允许以 SSH 登录账户执行任意远端命令，SFTP 目录限制不是命令沙箱。

## 从源码安装并接入

需要 Node.js 22.14 或更新版本及 npm。自动选择身份和运行测试还需要系统 OpenSSH 客户端；显式私钥模式不依赖该客户端。

1. 下载并解压 GitHub Release `v0.1.0` 的源码包，或克隆仓库后检出相应标签。在项目目录打开终端。
2. 按锁文件安装依赖并测试。本项目**不发布到 npm**，无需全局安装。

   ```sh
   npm ci --ignore-scripts --no-audit --no-fund
   npm test
   ```

3. 将 [config.example.toml](config.example.toml) 复制到仓库外的私有目录。修改 `host`、`user` 和 `trustedHostKey`。示例域名和指纹故意不可直接使用。通过独立可信渠道向服务器管理员核实完整 `SHA256:…` 主机指纹，不要直接信任首次连接返回的值。仅允许本人读取实际配置和私钥。
4. 在 MCP 客户端添加 stdio 服务。将下列路径改为实际绝对路径；Windows 的 JSON 也可以使用 `C:/apps/ssh-mcp-node/bin/ssh-mcp.js` 这样的正斜杠路径。客户端找不到 Node 时，`command` 请填写可执行文件绝对路径。

   ```json
   {
     "mcpServers": {
       "ssh-lab": {
         "command": "node",
         "args": ["/opt/ssh-mcp-node/bin/ssh-mcp.js", "--config", "/private/ssh-lab/config.toml"]
       }
     }
   }
   ```

5. 重启客户端，确认可发现 14 个工具。先以 `{}` 调用 `list-connections`，此操作不连接远端。获得目标授权后，可用 `{"profile":"lab","command":"hostname"}` 调用 `read-command` 并核对审批表单。

手动启动示例：`node bin/ssh-mcp.js --config /private/ssh-lab/config.toml`。进程会等候标准输入中的 MCP 消息，并非交互式终端。用 `--config`、`-c` 或 `SSH_MCP_NODE_CONFIG` 指定 TOML 或 `.json` 文件。只支持 `stdio` 和严格主机密钥校验。包声明了 `ssh-mcp` 和 `ssh-mcp-node` 两个入口名，推荐直接用 Node 启动以避免同名冲突。

## 配置与安全边界

- **主机选择**：`name`、可选 `alias` 和 `aliases` 在整个配置中必须唯一。省略 `profile` 时使用 `defaults.defaultProfile`，也可自动选择唯一配置。配置缺失或无效时进程以状态码 2 退出。建议使用绝对路径；`~/` 展开为运行服务的账户主目录。
- **显式认证优先且失败不回退**：`auth = "key"` 使用 `keyRef` 及可选的 `passphraseEnv`；`auth = "agent"` 使用 `SSH_AUTH_SOCK`；`auth = "password"` 使用 `passwordEnv` 指定的环境变量，未指定则按 `SSH_MCP_<规范化大写名称>_PASSWORD`、`SSH_MCP_PASSWORD` 的顺序查找。单独提供 `keyRef` 或 `passwordEnv` 也会选择对应方式。口令只通过服务环境传入，不写进命令行或仓库。
- **默认公钥身份**：省略全部认证字段时，启动和重载使用系统 `ssh -G` 解析主机、端口、全部适用的 `IdentityFile`、`IdentityAgent` 和 `IdentitiesOnly`。配置中指定的用户及端口优先。服务在同一连接上依次尝试允许的代理身份及其余配置私钥，不扫描目录、不提示输入口令、不回退到密码。可通过 `defaults.sshConfigPath` 选择 `-F` 文件。只使用可信的 SSH 配置及其 Include 文件，因为 OpenSSH 解析时可能执行 `Match exec`。网络传输和主机指纹验证仍由 `ssh2` 完成。
- **审批**：默认 `ask-all` 对每次使用主机配置的调用请求一次 MCP 表单。拒绝、取消、超时或客户端不支持表单均不执行。`list-connections`、`reload-config` 是不经此门禁的本地管理工具。`deny` 禁止该配置的调用。只有在**宿主已逐次授权且绝不会下发被拒请求**时，才应使用 `host` 省略服务的二次确认。服务无法证明宿主已完成审批，不能用它重试被拒绝的操作。`readOnly = true` 另行限制为 `read-command`、`list-sessions`、`read-session-output`、`sftp-list` 和 `sftp-download`。
- **文件边界**：SFTP 必须配置已存在的 POSIX 绝对目录 `remoteRoot`。双向文件落盘还要配置专用 `defaults.transferRoot`，与程序、配置和密钥分开。Unix 要求归本人所有且权限为 `0700`；Windows 需自行保护目录及父目录 ACL，服务不代查 Windows ACL。不要让不可信用户在传输时更换父目录。拒绝越界、符号链接和本地硬链接，SFTP v3 无法识别远端硬链接。

## 14 个工具

除 `list-connections`、`reload-config` 外均支持可选参数 `profile`。表中 `?` 表示可选项。响应包含文本，通常也有 `structuredContent`；非零退出设置 `isError` 并保留退出码和 stderr。文本中的常见秘密字段会尽力遮盖，但不能保证识别所有敏感信息。

| 工具 | 其他参数 | 行为 |
| --- | --- | --- |
| `list-connections` | 无 | 列出主机配置和连接状态，不登录。 |
| `read-command` | `command` | 只读命令白名单，校验参数，禁用 shell 操作符及 PTY。 |
| `run-command` | `command`, `session?`, `tty?` | 支持多行命令或复用已有交互会话。 |
| `open-session` | `name`, `type?`, `command?`, `ttlMs?` | 默认 `interactive`；`background` 必须指定命令。 |
| `list-sessions` | 无 | 列出该主机配置下的命名会话。 |
| `read-session-output` | `name`, `lines?` | 读取近期后台输出，默认 50 行。 |
| `close-session` | `name` | 关闭通道；对运行中的后台任务依次尝试 INT、TERM 和 KILL。 |
| `signal-process` | `pid`, `signal?` | 仅限本配置创建的活动后台通道；支持 INT、TERM（默认）、KILL。 |
| `sftp-list` | `remotePath`, `maxEntries?` | 默认 200 项，最多 1000 项，约 256 KiB 上限。 |
| `sftp-download` | `remotePath` | 读取 UTF-8 文本，并标记有损解码。 |
| `sftp-upload` | `remotePath`, `content` | 写入 UTF-8 文本，**直接覆盖同名普通文件**。 |
| `sftp-download-file` | `remotePath`, `localPath`, `overwrite?` | 按原字节下载到临时文件后发布，默认不覆盖。 |
| `sftp-upload-file` | `localPath`, `remotePath`, `overwrite?`, `mode?` | 文件内容不进入对话；权限值为十进制 1–511，新文件默认 `0600`。 |
| `reload-config` | `action?` | `status` 查看元数据和配置哈希；`reload` 先校验整个启动配置再切换。 |

## 使用限制

- `read-command` 同时校验命令和参数，支持 `pwd whoami id uname hostname uptime ls cat stat df du wc head tail grep find` 的部分选项。拒绝后不会回退到 `run-command`。须信任远端 POSIX shell 和 PATH，读取范围仍取决于 SSH 账户权限。
- 命名会话需要 POSIX shell。交互会话保留目录及环境，合并两路输出，不支持 PTY、标准输入及同会话并发调用。退出、替换 shell 或全屏程序可能破坏状态标记。发送信号不代表远端进程已经退出。
- 默认每次文件传输上限 256 MiB，文本工具另有 1 MiB 限制。超时覆盖整个操作。本地不覆盖发布要求支持硬链接。远端上传不是原子替换，中断后可能留下部分内容。连接超时可能中断共享该连接的其他请求；命令不会自动重放。
- 修改或移除现有 `transferRoot` 需要重启。重载失败保留原配置；删除主机或改变认证、访问设置可能关闭相应会话。
- 不提供 HTTP 监听、跳板、SSH 证书、完整 OpenSSH 仿真、角色系统、审计服务、`privileged-command` 或 `destructive-command`。本项目不能直接替代其他 SSH 服务的授权策略。

## 测试与卸载

`npm test` 会启动 MCP 子进程、Node 回环 SSH/SFTP 端和临时代理，使用临时测试密钥、隔离配置与测试文件，不需要真实服务器或生产凭据。测试端模拟命令结果，不通过本地 shell 执行任意输入。

卸载时先关闭命名会话，从 MCP 客户端移除对应条目并重启，再删除源码目录和其中安装的依赖。独立配置及传输目录请核对后自行处理。不要删除共用 SSH 密钥或系统 OpenSSH。

[MIT 许可](LICENSE) · [第三方许可与来源](THIRD_PARTY.md)
