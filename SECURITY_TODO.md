# 安全加固 TODO List

## P0：已知漏洞与权限提升防护

- [x] 升级 `url` 至 ≥2.5.9，修复 URL 解析栈溢出。
- [x] 升级 `tokio` 至安全版本。
- [x] 更新其他命中安全公告的依赖。`paste 1.0.15` 仅命中停止维护公告，无兼容的 `netlink-packet-core` 升级可移除此传递依赖，记录为后续关注项。
- [x] 限制网关端点必须使用 HTTPS。
- [x] Windows 高权限程序及 DLL 安装至受 ACL 保护的目录。
- [x] Windows `netsh.exe` 使用系统绝对路径。
- [x] Linux `ip` 命令使用系统绝对路径。

## P1：网络与协议安全

- [x] 限制网关下发的路由范围及数量。
- [x] 禁止捕获 VPN 网关及代理服务器的实际连接地址。
- [x] 校验网关分配的 IPv4 地址合法性。
- [x] 严格解析代理协议及 CONNECT 响应。
- [x] 限制验证码图片解码尺寸及内存使用量。
- [x] 验证异常 XML、HTTP 响应和畸形 IP 帧的处理。
- [x] 增加协议模糊测试（Fuzzing）。`tests/security.rs` 包含 4096 组确定性变异输入，覆盖帧、握手、URL 与 XML；长期覆盖率引导模糊测试可单独扩展。

## P2：认证与凭据安全

- [x] 收紧认证失败类型判断，防止误重试。
- [x] 校验验证码置信度为有限的 `[0,1]` 数值。
- [x] 清理密码序列化及 HTTP 请求过程中的敏感内存。应用自有密码和请求体缓冲区使用零化所有权，TLS/HTTP 库及操作系统内部副本无法保证逐字节清零。
- [x] 修复 Windows 密码解密后的非托管内存泄漏。
- [x] 缩短 Windows 明文密码驻留时间。
- [x] 避免 systemd 密码环境变量继承。仓库提供新的配置文件读取启动器和服务模板，已安装到系统。
- [x] 禁止 VPN 服务生成包含敏感信息的 Core Dump。Linux 在认证前关闭 RLIMIT_CORE 和进程 dumpable 属性，仓库服务模板设置 LimitCORE=0。
- [x] 过滤日志中的敏感信息和控制字符。

## P3：权限与供应链安全

- [x] 评估客户端最小权限运行方案。
- [x] 加固 systemd 服务权限和文件系统访问范围。
- [x] 校验官方 Wintun 下载文件的哈希及签名。官方 ZIP 的 SHA-256 已实测匹配官网；DLL 固定哈希在客户端验证，Authenticode 签名由 Windows 安装脚本及 CI 验证，待 Windows 实机执行。
- [x] 将 GitHub Actions 固定到可信的 commit SHA。
- [x] 在 CI 中加入自动依赖漏洞扫描。
- [x] 评估 Windows 可执行文件代码签名。README 记录 Authenticode 与可信时间戳要求；尚未持有签名证书，未对项目 EXE 签名。

## 验收

- [x] 已知可达的依赖漏洞全部修复。
- [x] 恶意协议输入安全测试通过。
- [x] 全部单元及集成测试通过。
- [ ] Linux 和 Windows 系统测试通过。Linux 默认模式、GSO/GRO、重连及加固 systemd 模拟网关测试已通过；Windows x64 类型检查通过，Windows 内核 TUN 和 PowerShell 实机测试待 CI/Windows 环境执行。
- [x] 真实 H3C 网关连接验证通过。安全加固版经独立临时 systemd 服务连接真实网关，Ping 4/4、丢包率 0%，停止后清理接口及路由。
- [x] 性能优化效果保持稳定。

## 本次仓库验收记录

- OSV 复查 Cargo.lock 全部 260 项第三方依赖，已知漏洞匹配为零，仅剩 `paste` 的停止维护公告（RUSTSEC-2024-0436）。
- Linux `cargo test --locked --all-targets` 53 项通过；Rustfmt、Clippy 和 Release 构建通过。
- Windows x64 `cargo check --locked --target x86_64-pc-windows-msvc --lib --bin inode` 通过，未生成 Windows EXE。
- 模拟网关真实 TUN 默认模式、GSO/GRO 模式及断线重连通过。加固的 systemd 临时单元仅授予 CAP_NET_ADMIN，使用 root-only 配置及匿名管道，真实内核 TUN Ping 4/4，正常停止并完成注销。
- 200 Mbps UDP 本地双向负载：上传 199.96 Mbps、下载 199.93 Mbps，客户端 CPU 14.0%，平均 RTT 3.508 ms。此前性能优化测试为 15.0% CPU、3.501 ms RTT，未观测到明显回退。
- 已安装安全加固版 `/usr/local/bin/inode` 及 systemd 启动器和服务模板。原 unit 备份为 `/etc/systemd/system/inode-vpn.service.pre-security`，服务保持停止、禁用开机启动。真实网关测试通过，平均 RTT 25.196 ms；Windows 实机系统验证仍待完成。
