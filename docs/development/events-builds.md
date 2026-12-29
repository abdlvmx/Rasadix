# Сборка обычной редакции и Rasadix Events

Основная сборка без тегов (или с прежним тегом `securityevents`) содержит SIEM и Standard. Переключение доступно администратору в настройках. Идентификатор комплекта остаётся `events` для совместимости обновлений. Для облегчённой сборки без модуля укажите `-tags standard` и для агента, и для сервера. Сбор событий
в Events выключен по умолчанию: администратор включает его для выбранных ПК
после настройки [HTTPS](../install/https.md). Сбор и отправка событий по HTTP недоступны.
Возможности и ограничения описаны в [документации Events](../guides/events.md).

На Windows x64 установите Go версии из `go.mod`. Выполняйте команды PowerShell
из корня репозитория; замените `1.1.0` нужной версией:

```powershell
./scripts/build-windows.ps1 -Version 1.1.0 -Edition all
./scripts/package-windows.ps1 -Version 1.1.0 -Edition standard -DistDir dist/standard
./scripts/package-windows.ps1 -Version 1.1.0 -Edition events -DistDir dist/events
```

| Редакция | EXE | Готовый комплект |
|---|---|---|
| Обычная | `dist/standard/rasadix.exe`, `dist/standard/agent.exe` | `dist/standard/Rasadix-Windows-x64.zip` |
| Events | `dist/events/rasadix.exe`, `dist/events/agent.exe` | `dist/events/Rasadix-Events-Windows-x64.zip` |

Каждый ZIP содержит ровно `rasadix.exe`, `agent.exe`, `START-HERE.txt` и
`SHA256SUMS.txt`. Внутренний файл сумм проверяет оба EXE; файл рядом с ZIP
также содержит сумму архива. Локальные базы, настройки и коды подключения
в комплект не включаются.

Сборка и упаковка по умолчанию используют `-Edition events`. Для облегчённого комплекта укажите `-Edition standard`. Собрать оба варианта можно с `-Edition all`.

```powershell
./scripts/build-windows.ps1 -Version 1.1.0
./scripts/package-windows.ps1 -Version 1.1.0
```

Обычная упаковка без `-DistDir` использует `dist/standard`. Для совместимости
с прежней ручной сборкой она также принимает EXE из `dist`, если каталога
`dist/standard` нет. Для Events по умолчанию используется `dist/events`.
При указании `-DistDir` упаковщик берёт EXE непосредственно из этого каталога.

Порядок сборки обязателен: сначала агент выбранной редакции, затем его копия
в `internal/agentbin/bin/agent.exe`, затем сервер той же редакции. Сервер
встраивает агент через `go:embed`. Helper выполняет этот порядок последовательно
для каждой редакции и блокирует параллельный запуск в том же workspace.
Не запускайте одновременно ручные сборки, меняющие встроенный агент.

Перед созданием архива упаковщик запускает `-edition` и `-version` у обоих
EXE, а также `-embedded-agent-edition` у сервера и `-build-version` у агента. Несовпадение редакций,
встроенного агента или версий останавливает упаковку. Флаги можно проверить
самостоятельно:

```powershell
./dist/events/rasadix.exe -edition
./dist/events/rasadix.exe -embedded-agent-edition
./dist/events/agent.exe -edition
./dist/events/rasadix.exe -version
./dist/events/agent.exe -version
./dist/events/agent.exe -build-version
```

Первые три команды должны вывести `events`. Сервер с `-version` и агент с
`-build-version` выводят одинаковую строку `Rasadix SIEM 1.1.0` с ревизией
Git и возможной отметкой «с правками». Для обычной редакции это `standard`
и `Rasadix 1.1.0`. Агент с `-version` выводит только `1.1.0`: этот формат
использует механизм самообновления.
Workflow релиза по тегу `v<версия>` выполняет проверки обеих редакций,
передаёт версию из тега helper и публикует оба ZIP вместе с их SHA-256.

Обычный push в `main` и pull request также проверяют тесты и `go vet` обеих
редакций, сборку обеих под Linux и оба комплекта Windows. Проверка ZIP сверяет
состав, контрольные суммы, версии сервера и агента и редакцию встроенного агента.
Обычный push не публикует Release. После проверки и отправки изменений выберите
новую, ещё не использованную версию и отправьте её тег:

```powershell
git tag v1.2.0
git push origin v1.2.0
```

`v1.2.0` — пример; не переиспользуйте уже опубликованный тег. Дождитесь успешного
workflow `release`, затем проверьте оба ZIP и `SHA256SUMS.txt` в GitHub Releases.

Устанавливайте сервер и агенты одной редакции. Обычное самообновление агента
отклоняет файл другой редакции. Для перехода между редакциями требуется
переустановка из выбранного комплекта; порядок и подготовка описаны в
[инструкции Events](../guides/events.md). Events не имеет сертификата СЗИ и не заявляется
заменой сертифицированных средств защиты.
