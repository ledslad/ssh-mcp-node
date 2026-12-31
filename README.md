# ssh-mcp-node

[简体中文](README.zh-CN.md) · [Example configuration](config.example.toml) · [Third-party software](THIRD_PARTY.md)

A standalone **stdio MCP server** for SSH commands, persistent sessions and SFTP transfers. It uses the official TypeScript MCP SDK and `ssh2`. The server only connects to named profiles in an operator-controlled file. Clients cannot supply a different host, login, key or transfer root in a tool call.

Start with a **dedicated, low-privilege account** and `readOnly = true`. A writable profile can execute arbitrary remote commands as its SSH user. Transfer roots do not sandbox shell commands.

## Install from source

You need Node.js 22.14 or newer and npm. Install the system OpenSSH client for automatic identity selection and the test suite. Explicit key authentication does not need it.

1. Download and unpack the `v0.1.0` GitHub Release source archive, or clone this repository and check out the tag. Open a terminal in the extracted project directory.
2. Install the locked dependencies. This project is **not published to npm**. No global installation is needed.

   ```sh
   npm ci --ignore-scripts --no-audit --no-fund
   npm test
   ```

3. Copy [config.example.toml](config.example.toml) to a private directory **outside** the checkout. Set `host`, `user` and `trustedHostKey`. The example deliberately uses an invalid hostname and fingerprint. Obtain the complete `SHA256:…` host key fingerprint from the server operator over a separate trusted channel; never trust an unverified first connection. Keep the file and any private keys owner-only.
4. Register a stdio server in your MCP client. Replace both example paths with absolute paths. On Windows, use forward slashes such as `C:/apps/ssh-mcp-node/bin/ssh-mcp.js` in JSON. If your client cannot find Node, specify its absolute executable path.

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

5. Restart the client, discover the 14 tools and call `list-connections` with `{}`. This does not open a network connection. For a first permitted read, call `read-command` with `{"profile":"lab","command":"hostname"}` and review the approval request.

For a manual launch, use `node bin/ssh-mcp.js --config /private/ssh-lab/config.toml`. It waits for MCP messages on stdin, not interactive shell input. `--config`, `-c` or `SSH_MCP_NODE_CONFIG` selects a TOML or `.json` file. The only transport is `stdio`, and the only host key mode is `strict`. The package declares `ssh-mcp` and `ssh-mcp-node` as bin aliases; direct Node invocation avoids collisions with other packages.

## Configuration and trust

- **Profiles:** `name`, optional `alias` and `aliases` must be unique across the configuration. Omit `profile` to use `defaults.defaultProfile` or the sole profile. A missing or invalid configuration exits with status 2. Use absolute paths; `~/` expands to the service user's home.
- **Explicit authentication takes precedence, without fallback.** Use `auth = "key"` with `keyRef` and optional `passphraseEnv`, `auth = "agent"` with `SSH_AUTH_SOCK`, or `auth = "password"` with `passwordEnv`. Without `passwordEnv`, password mode checks `SSH_MCP_<NORMALIZED_PROFILE>_PASSWORD` then `SSH_MCP_PASSWORD`. A lone `keyRef` or `passwordEnv` selects that method. Pass secret values in the service environment, never in command arguments or the repository.
- **Automatic public-key selection:** omit all authentication fields. At startup and reload, the system `ssh -G` resolves the host, port, configured identity files and agent policy (`IdentityAgent`, `IdentitiesOnly`). The profile's user and explicit port take precedence. The server tries eligible agent keys and remaining configured identities on one connection without directory scanning, password fallback or interactive unlocking. Supply `defaults.sshConfigPath` to select a trusted file via `-F`. Use only trusted SSH configuration and includes: OpenSSH itself may run `Match exec` during evaluation. Network transport and fingerprint verification remain in `ssh2`.
- **Approvals:** `ask-all` is the default. Every profile operation requires a one-time MCP form; refusal, cancellation, timeout or unsupported elicitation fails closed. `list-connections` and `reload-config` are local management tools outside that gate. `deny` disables profile calls. `host` skips the server's extra prompt **only for trusted hosts that already authorize each call**. The server cannot prove that an upstream approval occurred; never use this setting to retry a refused operation. `readOnly = true` independently restricts a profile to `read-command`, `list-sessions`, `read-session-output`, `sftp-list` and `sftp-download`.
- **Transfers:** SFTP requires an existing absolute POSIX `remoteRoot`. Disk-to-disk transfers also need a dedicated `defaults.transferRoot` outside the application, SSH keys and configuration. Use a private directory (Unix: owner-only mode `0700`; Windows: protect it and its parent directories with ACLs). The service does not verify Windows ACLs. Do not let untrusted users replace parent directories during a transfer. Existing directories only; traversal, symbolic links and local hard links are rejected. SFTP v3 cannot detect remote hard links.

## Tools

All tools except `list-connections` and `reload-config` accept an optional `profile`. `?` denotes optional arguments. Results include text and usually `structuredContent`. A nonzero exit sets `isError` and preserves the exit status and stderr. The server masks some common secrets in text, not all sensitive information.

| Tool | Other arguments | Behavior |
| --- | --- | --- |
| `list-connections` | — | List profiles and connection status without logging in. |
| `read-command` | `command` | One allowlisted command with restricted arguments, no shell operators or PTY. |
| `run-command` | `command`, `session?`, `tty?` | Execute a command, including multiline input, or reuse a named interactive shell. |
| `open-session` | `name`, `type?`, `command?`, `ttlMs?` | Start `interactive` (default) or `background` (requires a command). |
| `list-sessions` | — | List named sessions for a profile. |
| `read-session-output` | `name`, `lines?` | Return the most recent background output, 50 lines by default. |
| `close-session` | `name` | Close a channel; try INT, TERM and KILL in order for a live background command. |
| `signal-process` | `pid`, `signal?` | Request INT, TERM (default) or KILL only on a live background channel owned by this profile. |
| `sftp-list` | `remotePath`, `maxEntries?` | Return up to 200 entries by default, at most 1,000 and about 256 KiB. |
| `sftp-download` | `remotePath` | Read UTF-8 text and report lossy decoding. |
| `sftp-upload` | `remotePath`, `content` | Write UTF-8 text, **replacing an existing file**. |
| `sftp-download-file` | `remotePath`, `localPath`, `overwrite?` | Download exact bytes to a staged local file; no overwrite by default. |
| `sftp-upload-file` | `localPath`, `remotePath`, `overwrite?`, `mode?` | Send bytes without embedding them in chat. Mode is decimal 1–511; new files default to `0600`. |
| `reload-config` | `action?` | `status` reports metadata and the file hash. `reload` validates the whole startup file before switching. |

## Operational limits

- `read-command` checks arguments as well as names. Supported commands are `pwd whoami id uname hostname uptime ls cat stat df du wc head tail grep find`, with a subset of options. It never falls back to `run-command`. Use a trusted POSIX shell and PATH. Read access is still as broad as the SSH account permits.
- Named sessions require a POSIX shell. Interactive calls reuse the working directory and environment, merge stdout/stderr, do not support PTYs or stdin, and reject concurrent commands on one session. Exit, shell replacement and full-screen programs may break framing. SSH signals are requests, not proof a process exited.
- File tools default to 256 MiB per transfer. Text tools additionally cap payloads at 1 MiB. The transfer timeout covers the entire operation. Local no-overwrite publication requires hard-link support. Remote uploads are not atomic; interrupted writes may be partial. A transport timeout can interrupt other calls sharing the connection. No automatic command replay.
- Changing or removing an existing `transferRoot` requires a restart. A rejected reload retains the current configuration. Removing a profile or changing its connection identity or access settings can close its sessions.
- No HTTP listener, jump host, SSH certificate, full OpenSSH emulation, role system, audit service, `privileged-command` or `destructive-command`. This is not a drop-in policy replacement for another SSH server.

## Tests and removal

`npm test` starts an MCP subprocess, a Node SSH/SFTP loopback server and a temporary agent. It uses ephemeral test keys, a private fixture configuration and temporary files, not your servers or production credentials. The fixture simulates command results rather than executing arbitrary input in a local shell.

To uninstall, close named sessions, remove the MCP client entry, restart the client, and remove the extracted source directory and its installed dependencies. Review any separate configuration and transfer directories before deleting them. Do not remove shared SSH keys or your system OpenSSH installation.

[MIT license](LICENSE) · [Dependency licenses and provenance](THIRD_PARTY.md)
