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
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/matthart1983/netwatch/main/docs/media/demo-tour.gif">
    <img src="docs/media/demo-tour-light.gif" alt="netwatch 导览：Dashboard 上的流量和连接、Processes 中的单个程序、解码后的数据包、每个程序把数据发往哪里、总量统计；随后 Diagnose 在较慢的上行链路上运行负载测试，指出缓冲区膨胀并给出解决办法；Timeline 上的同一时刻；最后是 dense 视图" width="900">
  </picture>
</p>

<p align="center">
  <em><code>netwatch --view dense</code>。四个面板，没有多余的装饰，每个快捷键都标在边框上。下载向上生长，上传向下生长。</em>
</p>

<p align="center">
  曾入选 Github Awesome 的视频 <a href="https://www.youtube.com/watch?v=TBOtZ3mBktM&amp;t=112s">35 Self-Hosted Projects on GitHub</a>。
</p>

> 本页翻译了英文 [README](README.md) 的前半部分。如有出入，以英文版为准；其余部分和 `docs/` 下的文档目前只有英文版。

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

后台运行、Prometheus 导出、远程推送和实验性功能的说明见[英文 README](README.md#without-the-tui)。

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

## 更多

以下内容见英文 README：[视图](README.md#views)、[文档](README.md#docs)、[相关项目](README.md#related)、[致谢](README.md#thanks)、[参与贡献](README.md#contributing)。

## 许可证

MIT
