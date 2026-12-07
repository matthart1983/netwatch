<h1 align="center">netwatch</h1>

<p align="center">
  <strong>ターミナルで使うネットワーク診断ツール。</strong><br>
  Linux、macOS、Windows、FreeBSD に対応。
</p>

<p align="center"><a href="README.md">English</a> | <a href="README.zh-CN.md">简体中文</a> | <strong>日本語</strong> | <a href="README.ru.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/matthart1983/netwatch/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://github.com/matthart1983/netwatch/actions/workflows/ci.yml/badge.svg?branch=main" alt="main ブランチの CI ステータス"></a>
  <a href="https://github.com/matthart1983/netwatch/releases/latest"><img src="https://img.shields.io/github/v/release/matthart1983/netwatch" alt="最新リリース"></a>
</p>

<p align="center">
  <a title="Tool of The Week on Terminal Trove" href="https://terminaltrove.com/netwatch/"><img src="docs/media/terminal_trove_totw_badge.svg" alt="Terminal Trove Tool of The Week" height="54" /></a>
</p>

<p align="center">
  <img src="docs/media/demo-dense-light.gif" alt="明るいターミナルで表示した netwatch の dense ビュー：点字文字で描いた上下対称のスループットグラフ（ダウンロードは軸の上、アップロードは下）、インターフェースごとの速度とスパークライン、4 ホップ分のレイテンシ予算、選択したソケットのカーネル TCP 状態を含む接続テーブル" width="900">
</p>

<p align="center">
  <em><code>netwatch --view dense</code>。4 つのボックスだけで余計な装飾はなく、キー操作はすべて枠線上に表示されます。ダウンロードは軸から上へ、アップロードは下へ伸びます。</em>
</p>

<p align="center">
  Github Awesome の動画 <a href="https://www.youtube.com/watch?v=TBOtZ3mBktM&amp;t=112s">35 Self-Hosted Projects on GitHub</a> で紹介されました。
</p>

> このページは英語版 [README](README.md) の翻訳です。内容が食い違う場合は英語版が正です。`docs/` 以下のドキュメントは現在英語のみです。

netwatch は、マシンがネットワーク上で何をしているかを表示します。すべての接続と、OS が提供する場合はその背後にあるプロセス、外へ向かう経路の各ホップのレイテンシ、そしてキャプチャ権限があればアプリケーション層までデコードしたパケット。バイナリ 1 つで動き、設定は不要です。

## インストール

```bash
brew install netwatch                 # macOS / Linux
scoop install netwatch                # Windows（Npcap が必要）
cargo binstall netwatch-tui           # ビルド済みバイナリ（cargo-binstall が必要）
cargo install netwatch-tui            # ソースからビルド。Rust があればどこでも
paru -S netwatch-tui                  # Arch（AUR）
nix-shell -p netwatch                 # NixOS / Nix
conda install -c conda-forge netwatch # conda / mamba（Linux、macOS）
```

<details>
<summary><strong>Debian / Ubuntu</strong>（apt リポジトリ）</summary>

[apt リポジトリ](https://matthart1983.github.io/netwatch/)は署名されています：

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

**コンテナ：** `docker run --rm -it --net=host --pid=host --cap-add=NET_RAW ghcr.io/matthart1983/netwatch`

macOS、Linux（x86_64、aarch64、armv5te）、FreeBSD（x86_64）、Windows 向けの**バイナリ**は[リリースページ](https://github.com/matthart1983/netwatch/releases/latest)にあり、`.deb`、`.rpm`、チェックサム、署名付きのビルド来歴（provenance）も揃っています。Linux 版は静的リンクで、追加のインストールは不要です。Windows には [Npcap](https://npcap.com/#download) が必要です。

FreeBSD 版のバイナリには FreeBSD 13 以降が必要です。それより古い環境では `cargo install netwatch-tui` でソースからビルドしてください。
[ダウンロードの検証](docs/REFERENCE.md#verifying-a-download) · [すべての配布チャネル](docs/PACKAGING.md)。

## 実行

パケットキャプチャには昇格した権限が必要です。Linux では、[netwatch グループだけが実行できるようにしたバイナリ](docs/REFERENCE.md#running-without-sudo-linux)に `cap_net_raw,cap_bpf,cap_perfmon+eip` を付与するか、[systemd ユニット](packaging/systemd/netwatch.service)を使ってください。`sudo netwatch` でも動きますが、root で動かすとサンドボックスは多層防御の一層にすぎず、封じ込めは限定的です。詳しくは[脅威モデル](docs/THREAT-MODEL.md)を参照してください。

```bash
netwatch              # インターフェース、接続、設定。特権不要
sudo netwatch         # 動作するが、root での封じ込めは限定的
netwatch --lite       # 80x24 の 1 画面
netwatch --view dense # 4 つのボックス。130x44 以上
netwatch --demo       # 録画済みの Diagnose インシデントを再生。キャプチャ不要
```

`1`〜`9` と `0` でタブを切り替え、`V` で 3 つのビューを順に切り替え、`?` ですべてのキーを表示します。

### TUI を使わない場合

```bash
netwatch doctor                          # このホストで netwatch に見えるもの、見えない理由
netwatch diagnose run --budget 30s       # 時間制限付きの診断を 1 回。終了コード 0 は正常、1 は問題あり、2 は証拠不足
netwatch diagnose run --format json      # 同じ内容をスクリプト向けに
netwatch daemon --metrics                # 画面なしで動作。127.0.0.1:9464 で Prometheus /metrics を提供
netwatch uptime --since 7d               # 今週の障害：いつ、どのくらい、どのホップで起きたか
netwatch geoip update                    # オフライン GeoIP データベースをダウンロード
```

`daemon` は同じコレクターを画面なしで動かします。[systemd ユニット](packaging/systemd/netwatch.service)と [launchd エージェント](packaging/launchd/com.netwatch.agent.plist)が同梱されており、メトリクスの一覧は [Prometheus エクスポート](docs/observability-export.md)にあります。`--remote URL` と `NETWATCH_API_KEY` を指定すると、自分で運用するバックエンドへスナップショットを送信します。どちらも 1.x の間は受け付けられますが、動作は実験的で、データ形式は変わる可能性があります。AI Insights、`netwatch resolver set` と `recover`、PCAPNG のパケットコメント内の JSON も同様です：[対象範囲](docs/CAPABILITIES.md#experimental)。[すべてのコマンドとフラグ](docs/REFERENCE.md#command-line)。

## タブ

| # | タブ | 内容 |
|---|------|------|
| 1 | Dashboard | レイテンシのタイル、上下対称のスループット、通信を運んでいるリンク、プロセスごとにまとめた接続 |
| 2 | Connections | すべてのソケットとそのプロセス、PID、状態、GeoIP、RTT、再送 |
| 3 | Interfaces | アドレス、MTU、速度、エラー、ドロップ |
| 4 | Packets | リアルタイムのデコード、TLS 1.3 / 1.2 の復号、JA4、ストリーム追跡、表示フィルター、PCAPNG / PCAP エクスポート |
| 5 | Stats | プロトコルの内訳とハンドシェイク時間のヒストグラム |
| 6 | Topology | マシン、ゲートウェイ、DNS、主な通信先、traceroute、接続が続いている時間 |
| 7 | Timeline | TCP 状態別の接続とアラート |
| 8 | Processes | プロセスごとの帯域 |
| 9 | Diagnose | 問題、原因、対処、検証済みのクローズ。同じオブジェクトから `report.md` を生成 |
| 0 | Egress | 学習した宛先、昇格したポリシー、そこからのずれ |

[すべてのキー操作](docs/REFERENCE.md#keyboard-controls)、[表示フィルター](docs/REFERENCE.md#display-filters)、[デコーダー](docs/REFERENCE.md#deep-packet-inspection)、[テーマ](docs/REFERENCE.md#themes)、[設定](docs/REFERENCE.md#configuration)。

## ビュー

`V` で再起動せずに 3 つすべてを切り替えられます。コレクターは動き続けます。

| ビュー | サイズ | 用途 |
|---|---|---|
| Full | 任意 | 上記の 10 タブ |
| Lite（`--lite`） | 80x24 | Raspberry Pi への SSH セッションや tmux の分割ペイン |
| Dense（`--view dense`） | 130x44 以上 | ページ冒頭の画像：4 つのボックス、点字文字のスループット、カーネルの TCP 詳細 |

[このデザインにした理由](docs/DESIGN-0.30.md#8-dense-and-lite)。

## ドキュメント

以下のドキュメントは現在英語のみです。

| | |
|---|---|
| [リファレンス](docs/REFERENCE.md) | キー、フィルター、デコーダー、設定、権限 |
| [安定性](STABILITY.md) | 1.0 が約束すること、実験的なまま残るもの |
| [Diagnose](docs/REFERENCE.md#how-it-works) | ベースライン、30 のルール、順位付けされた原因、検証済みのクローズ |
| [TLS 復号](docs/REFERENCE.md#tls-13--12-decryption) | `SSLKEYLOGFILE` を netwatch に渡して自分の通信を読む |
| [Egress リンター](docs/egress-linter-plan.md) | 宛先を観測し、ポリシーに昇格させ、ブロックした通信をアラート |
| [セキュリティとフォレンジック](docs/REFERENCE.md#security--forensics) | ビーコニング、スキャン、DNS トンネリング、JA4、フライトレコーダー |
| [機能マトリクス](docs/CAPABILITIES.md) | プラットフォームの違い、診断の限界、検証範囲 |
| [プロセス特定の根拠](docs/attribution.md) | 識別、鮮度、カバレッジの分母、対照実験の結果 |
| [doctor コマンド](docs/doctor.md) | 読み取り専用のセットアップレポート、JSON での機能一覧、任意のキャプチャ確認 |
| [Design 0.30](docs/DESIGN-0.30.md) | 画面がこの見た目になっている理由 |
| [アーキテクチャ](docs/WIKI.md) | ランタイム、ソース構成、権限モデル、ビルドと検証の方法 |
| [AI Insights](docs/INSIGHTS.md) | Diagnose 内のオプションの LLM コメント。既定で無効。実験的 |
| [Prometheus エクスポート](docs/observability-export.md) | 公開しているメトリクスとスクレイプ設定 |
| [パッケージング](docs/PACKAGING.md) | すべての配布チャネルと、それぞれの更新方法 |
| [変更履歴](CHANGELOG.md) | すべてのリリース |

Diagnose がネットワークを誤って判断しましたか？見た内容と `netwatch diagnose run --format json` の出力を添えて [issue を作成](https://github.com/matthart1983/netwatch/issues/new?template=bug_report.md)してください。出力にはゲートウェイとリゾルバーのアドレスが含まれるので、公開したくない場合は削除してください。

## 関連プロジェクト

[syswatch](https://github.com/matthart1983/syswatch) と [diskwatch](https://github.com/matthart1983/diskwatch) は同じレイアウトと配色を使っています。[kernwatch](https://github.com/matthart1983/kernwatch) は Linux のスケジューリング、メモリ逼迫、ブロック I/O を扱います。[essh](https://github.com/matthart1983/essh) は接続が切れてもリモートシェルを維持するツールで、見た目も揃えています。

## 謝辞

パッケージングの多くは他の方々の仕事です。Dominiquini と kemelzaidan が AUR の [`netwatch-tui`](https://aur.archlinux.org/packages/netwatch-tui) と [`netwatch-tui-bin`](https://aur.archlinux.org/packages/netwatch-tui-bin) を、tomasrivera が [nixpkgs パッケージ](https://github.com/NixOS/nixpkgs/blob/nixos-unstable/pkgs/by-name/ne/netwatch/package.nix)を、[scillidan](https://github.com/scillidan) が [Scoop のエントリ](https://github.com/ScoopInstaller/Main/blob/master/bucket/netwatch.json)を、[pavelzw](https://github.com/pavelzw) が [conda-forge の feedstock](https://github.com/conda-forge/netwatch-feedstock) をメンテナンスしており、Homebrew のメンテナーがフォーミュラを core に取り込んでくれました。パッケージの問題はそれぞれのメンテナーへ、netwatch 自体のバグはこちらへ報告してください。

[@lamchau](https://github.com/lamchau)、[@fdncred](https://github.com/fdncred)、[@PeteE](https://github.com/PeteE) がパッチを送ってくれました。再現手順付きで issue を立ててくれた方、設計について議論してくれた方のおかげで、私の環境以外の多くのターミナルでも正しく表示されるようになっています。

## コントリビュート

[Discussions](https://github.com/matthart1983/netwatch/discussions)、[issues](https://github.com/matthart1983/netwatch/issues)、[CONTRIBUTING.md](CONTRIBUTING.md)。

## ライセンス

MIT
