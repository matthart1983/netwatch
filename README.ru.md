<h1 align="center">netwatch</h1>

<p align="center">
  <strong>Диагностика сети в терминале.</strong><br>
  Linux, macOS, Windows и FreeBSD.
</p>

<p align="center"><a href="README.md">English</a> | <a href="README.zh-CN.md">简体中文</a> | <a href="README.ja.md">日本語</a> | <strong>Русский</strong></p>

<p align="center">
  <a href="https://github.com/matthart1983/netwatch/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://github.com/matthart1983/netwatch/actions/workflows/ci.yml/badge.svg?branch=main" alt="Статус CI на main"></a>
  <a href="https://github.com/matthart1983/netwatch/releases/latest"><img src="https://img.shields.io/github/v/release/matthart1983/netwatch" alt="Последний релиз"></a>
</p>

<p align="center">
  <a title="Tool of The Week on Terminal Trove" href="https://terminaltrove.com/netwatch/"><img src="docs/media/terminal_trove_totw_badge.svg" alt="Terminal Trove Tool of The Week" height="54" /></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/matthart1983/netwatch/main/docs/media/demo-tour.gif">
    <img src="docs/media/demo-tour-light.gif" alt="Обзор netwatch: трафик и соединения на вкладке Dashboard, отдельные программы в Processes, разобранный пакет, куда каждая программа отправляет данные, итоги; затем Diagnose проводит нагрузочный тест на медленном исходящем канале, находит раздувание буфера и предлагает решение; тот же момент на Timeline и режим dense" width="900">
  </picture>
</p>

<p align="center">
  <em><code>netwatch --view dense</code>. Четыре панели, ничего лишнего, все клавиши подписаны на рамках. Загрузка растёт вверх от оси, отдача — вниз.</em>
</p>

<p align="center">
  Попал в видео Github Awesome <a href="https://www.youtube.com/watch?v=TBOtZ3mBktM&amp;t=112s">35 Self-Hosted Projects on GitHub</a>.
</p>

> Это перевод первой части английского [README](README.md). Если они расходятся, верна английская версия. Остальное и документация в `docs/` — только на английском.

netwatch показывает, что ваша машина делает в сети: каждое соединение и процесс за ним, если ОС это сообщает; задержку на каждом хопе по пути наружу; а при наличии прав на захват — пакеты, разобранные вплоть до прикладного уровня. Это один исполняемый файл, настройка не нужна.

## Установка

```bash
brew install netwatch                 # macOS / Linux
scoop install netwatch                # Windows (нужен Npcap)
cargo binstall netwatch-tui           # готовый бинарник (нужен cargo-binstall)
cargo install netwatch-tui            # сборка из исходников, везде, где есть Rust
paru -S netwatch-tui                  # Arch (AUR)
nix-shell -p netwatch                 # NixOS / Nix
conda install -c conda-forge netwatch # conda / mamba (Linux, macOS)
```

<details>
<summary><strong>Debian / Ubuntu</strong> (репозиторий apt)</summary>

[Репозиторий apt](https://matthart1983.github.io/netwatch/) подписан:

```bash
curl -fsSL https://matthart1983.github.io/netwatch/apt/netwatch.gpg \
  | sudo tee /usr/share/keyrings/netwatch.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/netwatch.gpg] \
https://matthart1983.github.io/netwatch/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/netwatch.list
sudo apt update && sudo apt install netwatch
```

</details>

**Fedora:** `sudo dnf copr enable matthart1983/netwatch && sudo dnf install netwatch`

**Контейнер:** `docker run --rm -it --net=host --pid=host --cap-add=NET_RAW ghcr.io/matthart1983/netwatch`

**Бинарники** для macOS, Linux (x86_64, aarch64, armv5te), FreeBSD (x86_64) и Windows лежат на [странице релизов](https://github.com/matthart1983/netwatch/releases/latest) вместе с `.deb`, `.rpm`, контрольными суммами и подписанным происхождением сборки (provenance). Сборки для Linux статические и ничего не требуют; для Windows нужен [Npcap](https://npcap.com/#download).

Бинарнику для FreeBSD нужна FreeBSD 13 или новее; на более старых версиях соберите из исходников: `cargo install netwatch-tui`.
[Проверка загрузки](docs/REFERENCE.md#verifying-a-download) · [все каналы](docs/PACKAGING.md).

## Запуск

Для захвата пакетов нужны повышенные права. В Linux выдайте `cap_net_raw,cap_bpf,cap_perfmon+eip` бинарнику, [доступному только группе netwatch](docs/REFERENCE.md#running-without-sudo-linux), или запустите [юнит systemd](packaging/systemd/netwatch.service). `sudo netwatch` работает, но под root песочница служит лишь дополнительным уровнем защиты, и изоляция ограничена. Подробнее — в [модели угроз](docs/THREAT-MODEL.md).

```bash
netwatch              # интерфейсы, соединения, конфигурация. Без привилегий.
sudo netwatch         # работает; изоляция под root ограничена
netwatch --lite       # один экран 80x24
netwatch --view dense # четыре панели, от 130x44
netwatch --demo       # воспроизвести записанный инцидент Diagnose, без захвата
```

`1`–`9` и `0` переключают вкладки, `V` перебирает три режима, `?` показывает все клавиши.

### Без TUI

```bash
netwatch doctor                          # что netwatch видит на этом хосте и почему не видит остальное
netwatch diagnose run --budget 30s       # одна диагностика с лимитом; код выхода 0 — чисто, 1 — проблема, 2 — нет данных
netwatch diagnose run --format json      # то же самое для скриптов
netwatch daemon --metrics                # без экрана; Prometheus /metrics на 127.0.0.1:9464
netwatch uptime --since 7d               # сбои за неделю: когда, как долго и какой хоп отказал
netwatch geoip update                    # скачать офлайн-базы GeoIP
```

Работа в фоне, экспорт в Prometheus, отправка снимков и экспериментальные функции описаны в [английском README](README.md#without-the-tui).

## Вкладки

| # | Вкладка | Что показывает |
|---|---------|----------------|
| 1 | Dashboard | Плитки задержки, зеркальный график трафика, канал, по которому он идёт, соединения, сгруппированные по процессам |
| 2 | Connections | Каждый сокет: процесс, PID, состояние, GeoIP, RTT, повторные передачи |
| 3 | Interfaces | Адреса, MTU, скорости, ошибки, потери |
| 4 | Packets | Разбор в реальном времени, расшифровка TLS 1.3 и 1.2, JA4, отслеживание потоков, фильтры отображения, экспорт в PCAPNG и PCAP |
| 5 | Stats | Разбивка по протоколам и гистограмма времени рукопожатий |
| 6 | Topology | Машина, шлюз, DNS, основные хосты, traceroute, сколько длится текущее подключение |
| 7 | Timeline | Соединения по состояниям TCP, с оповещениями |
| 8 | Processes | Полоса пропускания по процессам |
| 9 | Diagnose | Проблема, причина, исправление, подтверждённое закрытие. `report.md` из тех же объектов |
| 0 | Egress | Изученные адреса назначения, принятая политика, отклонения от неё |

[Все клавиши](docs/REFERENCE.md#keyboard-controls), [фильтры отображения](docs/REFERENCE.md#display-filters), [декодеры](docs/REFERENCE.md#deep-packet-inspection), [темы](docs/REFERENCE.md#themes), [конфигурация](docs/REFERENCE.md#configuration).

## Дальше

Остальное — в английском README: [режимы](README.md#views), [документация](README.md#docs), [похожие проекты](README.md#related), [благодарности](README.md#thanks), [участие](README.md#contributing).

## Лицензия

MIT
