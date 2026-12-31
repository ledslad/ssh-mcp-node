# Third-party software and provenance

This is an independent implementation of an SSH/SFTP server for the Model Context Protocol. Some tool names and parameter conventions follow the [public ssh-mcp interface](https://github.com/tufantunc/ssh-mcp#tools-16) for interoperability. This project does not import, wrap or redistribute that implementation. Compatibility is partial; configuration and approval semantics differ.

## Direct dependencies in v0.1.0

| Package | Version | Upstream source | License |
| --- | --- | --- | --- |
| `@modelcontextprotocol/sdk` | 1.32.3 | [TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk) | MIT |
| `smol-toml` | 1.9.1 | [smol-toml](https://github.com/squirrelchat/smol-toml) | BSD-3-Clause |
| `ssh2` | 1.17.0 | [ssh2](https://github.com/mscdex/ssh2) | MIT |
| `zod` | 4.6.7 | [Zod](https://github.com/colinhacks/zod) | MIT |

Only project source, tests, documentation and package metadata are distributed. No dependency implementation or binary is vendored. `npm ci` installs dependencies separately; their own license files and copyright notices apply. Keep those notices when redistributing dependencies.

[package-lock.json](package-lock.json) pins registry sources, versions and SHA-512 integrity values. The dependency tree also includes ISC, BSD-2-Clause and Unlicense packages. For `ssh2`, `cpu-features` and `buildcheck`, the lockfile lacks an SPDX field; the packages' `LICENSE` files contain the MIT terms. OpenSSH is a separate system prerequisite for identity resolution and tests, not bundled here.

本项目独立实现 SSH/SFTP 工具，仅参考公开接口约定，不依赖或分发其他 SSH MCP 服务实现。源码仓库不内置第三方包或二进制文件；依赖由 npm 根据锁文件单独安装，各包适用其自身许可。重新分发依赖时须保留相应版权与许可声明。自动身份解析和测试使用系统 OpenSSH，仓库不包含该程序。
