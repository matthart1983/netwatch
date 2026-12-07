<h1 align="center">netwatch</h1>

<p align="center">
  <strong>终端里的网络诊断工具。</strong><br>
  支持 Linux、macOS、Windows 和 FreeBSD。
</p>

<p align="center"><a href="README.md">English</a> | <strong>简体中文</strong> | <a href="README.ja.md">日本語</a> | <a href="README.ru.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/matthart1983/netwatch/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://github.com/matthart1983/netwatch/actions/workflows/ci.yml/badge.svg?branch=main" alt="main 分支的 CI 状态"></a>
  <a href="https://github.com/matthart1983/netwatch/releases/latest"><img src="https://img.shields.io/github/v/release/matthart1983/netwatch" alt="最新版本"></a>
</p>

<p align="center">
  <a title="Tool of The Week on Terminal Trove" href="https://terminaltrove.com/netwatch/"><img src="docs/media/terminal_trove_totw_badge.svg" alt="Terminal Trove Tool of The Week" height="54" /></a>
</p>

<p align="center">
  <img src="docs/media/demo-dense-light.gif" alt="netwatch 的 dense 视图（浅色终端）：上下镜像的盲文点阵吞吐量图，下载在坐标轴上方，上传在下方；另有各网卡速率和迷你曲线、四跳延迟预算，以及带有所选套接字内核 TCP 状态的连接表" width="900">
</p>

<p align="center">
  <em><code>netwatch --view dense</code>。四个面板，没有多余的装饰，每个快捷键都标在边框上。下载向上生长，上传向下生长。</em>
</p>

<p align="center">
  曾入选 Github Awesome 的视频 <a href="https://www.youtube.com/watch?v=TBOtZ3mBktM&amp;t=112s">35 Self-Hosted Projects on GitHub</a>。
</p>

> 本页是英文 [README](README.md) 的译文。如有出入，以英文版为准；`docs/` 下的文档目前只有英文版。

netwatch 展示你的机器在网络上做了什么：每个连接，以及操作系统能提供时对应的进程；出站路径上每一跳的延迟；在拥有抓包权限时，还能把数据包解码到应用层。它只是一个二进制文件，不需要任何配置。

## 安装

```bash
brew install netwatch                 # macOS / Linux
scoop install netwatch                # Windows（需要 Npcap）
cargo binstall netwatch-tui           # 预编译二进制（需要 cargo-binstall）
cargo install netwatch-tui            # 从源码编译，装有 Rust 的机器都可以
paru -S netwatch-tui                  # Arch（AUR）
nix-shell -p netwatch                 # NixOS / Nix
conda install -c conda-forge netwatch # conda / mamba（Linux、macOS）
```

<details>
<summary><strong>Debian / Ubuntu</strong>（apt 软件源）</summary>

[apt 软件源](https://matthart1983.github.io/netwatch/)已签名：

```bash
curl -fsSL https://matthart1983.github.io/netwatch/apt/netwatch.gpg \
  | sudo tee /usr/share/keyrings/netwatch.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/netwatch.gpg] \
https://matthart1983.github.io/netwatch/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/netwatch.list
sudo apt update && sudo apt install netwatch
```

</details>

**Fedora：** `sudo dnf copr enable matthart1983/netwatch && sudo dnf install netwatch`

**容器：** `docker run --rm -it --net=host --pid=host --cap-add=NET_RAW ghcr.io/matthart1983/netwatch`

**二进制文件**（macOS、Linux x86_64 / aarch64 / armv5te、FreeBSD x86_64 和 Windows）在[发布页](https://github.com/matthart1983/netwatch/releases/latest)下载，同时提供 `.deb`、`.rpm`、校验和与签名的构建溯源。Linux 版本是静态链接的，无需安装任何依赖；Windows 需要 [Npcap](https://npcap.com/#download)。

FreeBSD 二进制需要 FreeBSD 13 或更新版本；更老的系统请用 `cargo install netwatch-tui` 从源码编译。
[校验下载文件](docs/REFERENCE.md#verifying-a-download) · [所有安装渠道](docs/PACKAGING.md)。

## 运行

抓包需要提升权限。在 Linux 上，可以给一个[仅限 netwatch 用户组执行的二进制](docs/REFERENCE.md#running-without-sudo-linux)授予 `cap_net_raw,cap_bpf,cap_perfmon+eip`，或者运行 [systemd 单元](packaging/systemd/netwatch.service)。`sudo netwatch` 也能用，但以 root 身份运行时，沙箱只是纵深防御，隔离能力有限。详见[威胁模型](docs/THREAT-MODEL.md)。

```bash
netwatch              # 网卡、连接、配置。不需要特权。
sudo netwatch         # 可用；root 下的隔离能力有限
netwatch --lite       # 一个 80x24 的屏幕
netwatch --view dense # 四个面板，需要 130x44 或更大的终端
netwatch --demo       # 回放一次录制的 Diagnose 故障，无需抓包
```

`1` 到 `9` 和 `0` 切换标签页，`V` 在三种视图间循环，`?` 显示全部快捷键。

### 不使用 TUI

```bash
netwatch doctor                          # netwatch 在这台主机上能看到什么，以及看不到的原因
netwatch diagnose run --budget 30s       # 一次限时诊断；退出码 0 正常，1 有问题，2 证据不足
netwatch diagnose run --format json      # 同上，输出 JSON，便于脚本处理
netwatch daemon --metrics                # 无界面运行；在 127.0.0.1:9464 提供 Prometheus /metrics
netwatch uptime --since 7d               # 本周的中断：何时、持续多久、哪一跳出了问题
netwatch geoip update                    # 下载离线 GeoIP 数据库
```

`daemon` 运行同一套采集器，只是没有界面；随附 [systemd 单元](packaging/systemd/netwatch.service)和 [launchd 代理](packaging/launchd/com.netwatch.agent.plist)，指标列表见 [Prometheus 导出](docs/observability-export.md)。`--remote URL` 配合 `NETWATCH_API_KEY` 可把快照推送到你自己运行的后端。两者在整个 1.x 期间都会继续被接受，但它们的行为仍属实验性质：数据格式可能变化。AI Insights、`netwatch resolver set` 与 `recover`，以及 PCAPNG 数据包注释中的 JSON 同样是实验性的：[涵盖范围](docs/CAPABILITIES.md#experimental)。[全部命令和参数](docs/REFERENCE.md#command-line)。

## 标签页

| # | 标签页 | 内容 |
|---|--------|------|
| 1 | Dashboard | 延迟指标块、镜像吞吐量图、承载流量的链路、按进程汇总的连接 |
| 2 | Connections | 每个套接字及其进程、PID、状态、GeoIP、RTT、重传 |
| 3 | Interfaces | 地址、MTU、速率、错误、丢包 |
| 4 | Packets | 实时解码，TLS 1.3 和 1.2 解密，JA4，流跟踪，显示过滤器，PCAPNG 和 PCAP 导出 |
| 5 | Stats | 协议占比与握手耗时直方图 |
| 6 | Topology | 本机、网关、DNS、主要主机、路由追踪、连接已持续的时间 |
| 7 | Timeline | 按 TCP 状态划分的连接，附带告警 |
| 8 | Processes | 每个进程的带宽 |
| 9 | Diagnose | 问题、原因、修复、已验证的关闭。同一批对象生成 `report.md` |
| 0 | Egress | 学到的目的地、已提升的策略、偏离情况 |

[全部快捷键](docs/REFERENCE.md#keyboard-controls)、[显示过滤器](docs/REFERENCE.md#display-filters)、[解码器](docs/REFERENCE.md#deep-packet-inspection)、[主题](docs/REFERENCE.md#themes)、[配置](docs/REFERENCE.md#configuration)。

## 视图

`V` 可以在三种视图间切换，无需重启；采集器一直在运行。

| 视图 | 尺寸 | 适用场景 |
|---|---|---|
| Full | 任意 | 上面的十个标签页 |
| Lite（`--lite`） | 80x24 | SSH 登录树莓派，或 tmux 分屏 |
| Dense（`--view dense`） | 130x44 以上 | 首图所示：四个面板、盲文点阵吞吐量图、内核 TCP 细节 |

[为什么是这个样子](docs/DESIGN-0.30.md#8-dense-and-lite)。

## 文档

以下文档目前只有英文版。

| | |
|---|---|
| [参考手册](docs/REFERENCE.md) | 快捷键、过滤器、解码器、配置、权限 |
| [稳定性](STABILITY.md) | 1.0 的承诺，以及哪些仍属实验性质 |
| [Diagnose](docs/REFERENCE.md#how-it-works) | 基线、30 条规则、按排序的原因、已验证的关闭 |
| [TLS 解密](docs/REFERENCE.md#tls-13--12-decryption) | 把 `SSLKEYLOGFILE` 指向 netwatch，查看你自己的流量 |
| [出站流量检查](docs/egress-linter-plan.md) | 观察目的地，提升为策略，对被你拦截的流量告警 |
| [安全与取证](docs/REFERENCE.md#security--forensics) | 信标、扫描、DNS 隧道、JA4、飞行记录器 |
| [能力矩阵](docs/CAPABILITIES.md) | 平台差异、诊断局限与验证范围 |
| [归因证据](docs/attribution.md) | 身份、时效性、覆盖率分母与对照结果 |
| [Doctor 命令](docs/doctor.md) | 只读的环境报告、JSON 能力清单和可选的抓包检查 |
| [Design 0.30](docs/DESIGN-0.30.md) | 界面为什么是现在这个样子 |
| [架构](docs/WIKI.md) | 运行时、源码结构、权限模型、如何构建和验证 |
| [AI Insights](docs/INSIGHTS.md) | Diagnose 中可选的 LLM 点评，默认关闭。实验性功能 |
| [Prometheus 导出](docs/observability-export.md) | 暴露的指标和抓取配置 |
| [打包](docs/PACKAGING.md) | 所有渠道，以及各渠道由谁更新 |
| [更新日志](CHANGELOG.md) | 每个版本 |

Diagnose 误判了你的网络？请[提交 issue](https://github.com/matthart1983/netwatch/issues/new?template=bug_report.md)，附上你看到的现象和 `netwatch diagnose run --format json` 的输出。输出里含有你的网关和解析器地址，如果不想公开，请先自行删去。

## 相关项目

[syswatch](https://github.com/matthart1983/syswatch) 和 [diskwatch](https://github.com/matthart1983/diskwatch) 使用相同的布局和配色。[kernwatch](https://github.com/matthart1983/kernwatch) 关注 Linux 调度、内存压力和块设备 I/O。[essh](https://github.com/matthart1983/essh) 在连接中断时保持远程 shell 不掉线，外观与前几个一致。

## 致谢

许多打包工作是其他人完成的。Dominiquini 和 kemelzaidan 在 AUR 上维护 [`netwatch-tui`](https://aur.archlinux.org/packages/netwatch-tui) 和 [`netwatch-tui-bin`](https://aur.archlinux.org/packages/netwatch-tui-bin)，tomasrivera 维护 [nixpkgs 软件包](https://github.com/NixOS/nixpkgs/blob/nixos-unstable/pkgs/by-name/ne/netwatch/package.nix)，[scillidan](https://github.com/scillidan) 维护 [Scoop 条目](https://github.com/ScoopInstaller/Main/blob/master/bucket/netwatch.json)，[pavelzw](https://github.com/pavelzw) 维护 [conda-forge feedstock](https://github.com/conda-forge/netwatch-feedstock)，Homebrew 维护者把配方收入了 core。打包问题请反馈给他们，netwatch 本身的 bug 请反馈到这里。

[@lamchau](https://github.com/lamchau)、[@fdncred](https://github.com/fdncred) 和 [@PeteE](https://github.com/PeteE) 提交过补丁。每一位附上复现步骤提交 issue、或在设计问题上与我争论过的人，都让输出在比我的终端更多的终端上是正确的。

## 参与贡献

[Discussions](https://github.com/matthart1983/netwatch/discussions)、[issues](https://github.com/matthart1983/netwatch/issues)、[CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

MIT
