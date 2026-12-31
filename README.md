# Rasadix 2.0

[English](README.en.md) · [Документация](docs/README.md) · [История версий](CHANGELOG.md)

[![Скачать](https://img.shields.io/github/v/release/abdlvmx/Rasadix?label=Release)](https://github.com/abdlvmx/Rasadix/releases/latest)
[![CI](https://github.com/abdlvmx/Rasadix/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abdlvmx/Rasadix/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Rasadix помогает администратору следить за компьютерами, разбирать инциденты безопасности и вести заявки в одной веб-панели. Сервер и агенты работают на Windows, Linux и macOS. Можно объединить разные ОС в одной сети без домена и отдельного сервера баз данных.

**[Скачать готовую сборку](https://github.com/abdlvmx/Rasadix/releases/latest)** · [Первый запуск](docs/install/first-start.md) · [Linux и macOS](docs/install/platforms.md) · [Docker](docs/install/docker.md) · [Расследования](docs/guides/events.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/dashboard.png">
  <img alt="Обзор инфраструктуры с доступностью устройств, заявками и графиком нагрузки" src="docs/screenshots/dashboard.png">
</picture>

## Скачать Rasadix 2.0.1

Для первого знакомства выберите **Events**. В одном комплекте есть сервер, агент и два режима работы. Если нужен только учёт и мониторинг без сборщика событий, выберите **Standard**.

| Платформа | Events · SIEM и Standard | Только Standard |
|---|---|---|
| Windows x64 | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-Windows-x64.zip) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Windows-x64.zip) |
| Linux x64 | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-linux-amd64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-linux-amd64.tar.gz) |
| Linux ARM64 | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-linux-arm64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-linux-arm64.tar.gz) |
| macOS Apple Silicon | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-macOS-arm64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-macOS-arm64.tar.gz) |
| macOS Intel | [Events](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Events-macOS-amd64.tar.gz) | [Standard](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-macOS-amd64.tar.gz) |

[Docker Compose](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-Compose.tar.gz) · [GHCR](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/Rasadix-GHCR.tar.gz) · [SHA256SUMS.txt](https://github.com/abdlvmx/Rasadix/releases/download/v2.0.1/SHA256SUMS.txt)

**Обновляетесь с 1.x?** Остановите сервер и сохраните весь каталог данных, включая конфигурацию и ключи. [Порядок обновления и отката](docs/install/upgrade-2.0.md).

## Что нового в 2.0

- **Уязвимости ПО.** Сопоставляйте инвентаризацию с локальной копией NVD, проверяйте условия совпадения, учитывайте KEV и EPSS при выборе приоритета. Назначайте ответственного и срок исправления.
- **Расследования.** Изучайте связи между событиями, сравнивайте входы с обычным поведением пользователей и настраивайте сценарии SOAR. [Руководство по SIEM](docs/guides/events.md).
- **Рабочее пространство.** Настраивайте виджеты, сохраняйте представления и находите действия через Ctrl+K. [Руководство по интерфейсу](docs/guides/workspace.md).

## Попробовать за несколько минут

1. В разделе **Assets** на странице выпуска скачайте для Windows x64 файл `Rasadix-Events-Windows-x64.zip`. Для Linux и macOS выберите [архив под свою архитектуру](docs/install/platforms.md).
2. Распакуйте архив. В Windows откройте `rasadix.exe` и выберите **Посмотреть демо**. В Linux и macOS выполните `./rasadix -demo`.
3. Войдите в локальную панель с демонстрационными данными `admin` / `Parol12345`. Откройте **Обзор**, затем **Производительность**, чтобы сравнить нагрузку на компьютеры.

Демо работает на локальном компьютере, использует временную базу и не сканирует сеть. Все снимки ниже сделаны в этом режиме.

Устанавливайте сервер и агенты из одной редакции. В комплекте Events администратор выбирает режим для всего сервера в **Настройки → Режим работы**. В демо режим фиксирован.

**Обновление с NetAdmin.** До v1.3.0 включительно проект выходил под именем NetAdmin. Перед обновлением сделайте резервную копию. Существующий сервер с пользователями без базы событий сохранит Standard. Для перехода на Events замените также агенты. [Подробности переключения и судьба очередей](docs/guides/events.md).

## Что видно в панели

### Производительность

Сравните загрузку процессора, памяти и диска. Тепловая карта показывает, в какие часы росла нагрузка, а список справа помогает выбрать компьютер для проверки.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/performance.png">
  <img alt="Динамика нагрузки, тепловая карта CPU по часам и самые загруженные устройства" src="docs/screenshots/performance.png">
</picture>

### Карта сети и инвентаризация

На карте видно, какие узлы потеряли связь. В списке устройств можно отфильтровать компьютеры по состоянию агента, открыть карточку или проверить порты.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/network-map.png">
  <img alt="Карта связей устройств с доступностью и загрузкой CPU" src="docs/screenshots/network-map.png">
</picture>

<details>
<summary>Показать список устройств и фильтры</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/devices.png">
  <img alt="Устройства с IP-адресами, сотрудниками, версиями агентов и статусами" src="docs/screenshots/devices.png">
</picture>

</details>

### События безопасности

Настройте [HTTPS](docs/install/https.md), затем разрешите сбор журналов на выбранных устройствах [Windows](docs/guides/windows-events.md) и [Linux](docs/guides/linux-events.md). По умолчанию сбор выключен.

В [центре инцидентов](docs/guides/events.md) можно объединить связанные обнаружения в расследование, назначить ответственного и срок, добавить комментарии и сохранить отчёт в PDF.

В демо откройте **Центр инцидентов** и выберите BUH-01. После серии неудачных попыток входа на этом компьютере произошёл успешный вход. Сравните его с двумя другими устройствами.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dark/incidents.png">
  <img alt="Четыре обнаружения на трёх компьютерах в демо SIEM" src="docs/screenshots/incidents.png">
</picture>

## Развернуть сервер

- **Windows** — откройте `rasadix.exe`, выберите **Настроить сервер** и следуйте [мастеру установки](docs/install/first-start.md).
- **Linux и macOS** — используйте [инструкции для сервера и агента](docs/install/platforms.md).
- **Docker на Linux x64 или ARM64** — распакуйте `Rasadix-GHCR.tar.gz` и выполните в каталоге комплекта команду ниже. [Готовые образы](docs/install/ghcr.md) · [Сборка из исходников](docs/install/docker.md).

```sh
sh scripts/compose-update.sh --ghcr
```

Откройте [локальную панель](http://127.0.0.1:8765), создайте администратора и скачайте агент из настроек. Перед подключением других компьютеров проверьте, что адрес сервера доступен с них.

## Документация

- [Безопасность](docs/guides/security.md) · [Эксплуатация](docs/guides/operations.md) · [Развёртывание](docs/install/deploy.md)
- [Группы устройств](docs/guides/device-groups.md) · [Центр задач](docs/guides/task-center.md) · [Задачи агента](docs/guides/agent-tasks.md)
- [Сборки Events](docs/development/events-builds.md) · [Переход с NetAdmin](docs/install/rasadix.md) · [Лицензия MIT](LICENSE)

[Архитектура](docs/development/architecture.md) · [Участие в разработке](CONTRIBUTING.md) · [Сообщить об уязвимости](SECURITY.md)
