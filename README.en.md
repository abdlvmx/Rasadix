# Rasadix 2.0

[Русский](README.md) · [Download](https://github.com/abdlvmx/Rasadix/releases/latest) · [Release history](CHANGELOG.md) · [Documentation in Russian](docs/README.md)

Rasadix is a self-hosted web console for device inventory, network monitoring, help desk tickets and security investigations. A single server can manage Windows, Linux and macOS agents. You can run it without a domain or a separate database server.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/dashboard.png">
  <img alt="Fleet overview with availability, open tickets and device load" src="docs/screenshots/dashboard.png">
</picture>

## Download 2.0.1

Choose Events for a new SIEM installation. Before upgrading, stop the server and back up the entire data directory, including keys and configuration. [Upgrade guide in Russian](docs/install/upgrade-2.0.md).

| Platform | Events · SIEM + Standard | Standard |
|---|---|---|
| Windows x64 | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-Windows-x64.zip) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Windows-x64.zip) |
| Linux x64 | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-linux-amd64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-linux-amd64.tar.gz) |
| Linux ARM64 | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-linux-arm64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-linux-arm64.tar.gz) |
| macOS Apple Silicon | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-macOS-arm64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-macOS-arm64.tar.gz) |
| macOS Intel | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-macOS-amd64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-macOS-amd64.tar.gz) |

[Docker Compose](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Compose.tar.gz) · [GHCR](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-GHCR.tar.gz) · [SHA256SUMS.txt](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/SHA256SUMS.txt)

## Try the demo

1. Open **Assets** on the [latest release](https://github.com/abdlvmx/Rasadix/releases/latest). Choose the Events archive for your platform and verify it against SHA256SUMS.txt.
2. Extract the archive. On Windows, run `rasadix.exe -demo`. On Linux or macOS, run `./rasadix -demo`.
3. Open [the local console](http://127.0.0.1:8765). Sign in with the demo credentials `admin` / `Parol12345`. The user interface is in Russian.

The demo uses temporary data and does not scan your network. Open **Центр инцидентов** and inspect BUH-01. Compare its successful sign-in after repeated failures with the other two computers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/incidents.png">
  <img alt="Four detections across three simulated endpoints" src="docs/screenshots/incidents.png">
</picture>

## What's new

Compare software inventory with a local NVD mirror and review matches using KEV and EPSS. Assign remediation tasks and track version changes. Investigate related events with a link graph, behavior summaries and automation playbooks. Use Ctrl+K to find actions and save your preferred dashboard layout.

Events starts in SIEM mode on a new installation. Administrators can switch the entire server to Standard under **Настройки → Режим работы**. Packages without `Events-` only support Standard and omit the collector. Keep server and agents on the same edition.

## Deploy

- **Windows** — run the setup wizard in `rasadix.exe`. See START-HERE.txt inside the archive.
- **Linux and macOS** — follow START-HERE.md for service installation and agent registration.
- **Docker on Linux** — extract `Rasadix-GHCR.tar.gz` and run `sh scripts/compose-update.sh --ghcr` from the extracted directory.

Create an administrator in the local console. Configure [HTTPS](docs/install/https.md) before enabling log collection on individual Windows or Linux endpoints. Collection is off by default. Back up your data before [upgrading from NetAdmin](docs/install/rasadix.md).

## Explore the console

Compare CPU, memory and disk usage across devices. The hourly heatmap helps identify when load increased.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/performance.png">
  <img alt="Performance trends and CPU heatmap" src="docs/screenshots/performance.png">
</picture>

Use the network map to find disconnected devices. Open the inventory to check agent versions and assigned employees.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/network-map.png">
  <img alt="Network topology and offline nodes" src="docs/screenshots/network-map.png">
</picture>

<details>
<summary>Device inventory</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/devices.png">
  <img alt="Inventory and filters" src="docs/screenshots/devices.png">
</picture>

</details>

## License

[MIT](LICENSE)

[Architecture](docs/development/architecture.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
