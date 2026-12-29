# Rasadix

[Русский](README.md) · [Download](https://github.com/abdlvmx/Rasadix/releases/latest) · [Release history](CHANGELOG.md) · [Documentation in Russian](docs/README.md)

Rasadix is a self-hosted web console for device inventory, network monitoring, help desk tickets and security investigations. A single server can manage Windows, Linux and macOS agents. You can run it without a domain or a separate database server.

![Fleet overview with availability, open tickets and device load](docs/screenshots/dashboard.png)

## Try the demo

1. Open **Assets** on the [latest release](https://github.com/abdlvmx/Rasadix/releases/latest). Choose the Events archive for your platform and verify it against SHA256SUMS.txt.
2. Extract the archive. On Windows, run `rasadix.exe -demo`. On Linux or macOS, run `./rasadix -demo`.
3. Open [the local console](http://127.0.0.1:8765). Sign in with the demo credentials `admin` / `Parol12345`. The user interface is in Russian.

The demo uses temporary data and does not scan your network. Open **Центр инцидентов** and inspect BUH-01. Compare its successful sign-in after repeated failures with the other two computers.

![Four detections across three simulated endpoints](docs/screenshots/incidents.png)

## Choose a package

| Platform | Events archive |
| --- | --- |
| Windows x64 | Rasadix-Events-Windows-x64.zip |
| Linux x64 or ARM64 | Rasadix-Events-linux-amd64.tar.gz or Rasadix-Events-linux-arm64.tar.gz |
| macOS Intel or Apple Silicon | Rasadix-Events-macOS-amd64.tar.gz or Rasadix-Events-macOS-arm64.tar.gz |

Events starts in SIEM mode on a new installation. Administrators can switch the entire server to Standard under **Настройки → Режим работы**. Packages without `Events-` only support Standard and omit the collector. Keep server and agents on the same edition.

## Deploy

- **Windows** — run the setup wizard in `rasadix.exe`. See START-HERE.txt inside the archive.
- **Linux and macOS** — follow START-HERE.md for service installation and agent registration.
- **Docker on Linux** — extract `Rasadix-GHCR.tar.gz` and run `sh scripts/compose-update.sh --ghcr` from the extracted directory.

Create an administrator in the local console. Configure [HTTPS](docs/install/https.md) before enabling log collection on individual Windows or Linux endpoints. Collection is off by default. Back up your data before [upgrading from NetAdmin](docs/install/rasadix.md).

## Explore the console

Compare CPU, memory and disk usage across devices. The hourly heatmap helps identify when load increased.

![Performance trends and CPU heatmap](docs/screenshots/performance.png)

Use the network map to find disconnected devices. Open the inventory to check agent versions and assigned employees.

![Network topology and offline nodes](docs/screenshots/network-map.png)

<details>
<summary>Device inventory</summary>

![Inventory and filters](docs/screenshots/devices.png)

</details>

## License

[MIT](LICENSE)
