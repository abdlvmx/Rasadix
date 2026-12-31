// Команда agent собирает метрики и инвентарь для Rasadix.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	jitter "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"rasadix/internal/agentstatus"
	"rasadix/internal/edition"
	"rasadix/internal/taskrun"
	"rasadix/internal/version"
	"rasadix/internal/wincon"
	"rasadix/internal/winsvc"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/mem"
)

// agentVersion — версия сборки агента. Уходит в heartbeat, чтобы на сервере
// было видно, какие машины ещё не обновились.
//
// Номер общий с сервером: собираются они из одного дерева и уезжают одним
// релизом (см. internal/version). Раньше он жил здесь константой — и версия
// была только у агента, а сервер о своей не знал ничего.
var agentVersion = version.Value

// serverURL и token заполняет loadSettings в начале main: источников теперь два
// (файл настроек рядом с агентом и переменные окружения), и выбирать между ними
// на этапе инициализации пакета негде.
var (
	serverURL string
	token     string // enrollment-токен, только для первой регистрации
)

// normalizeServerURL достраивает адрес сервера до пригодного для запроса вида.
//
// Адрес вписывают руками в install_agent.bat на каждой машине, и «192.168.1.64»
// вместо «http://192.168.1.64:8765» — самая частая опечатка: агент запускается,
// но каждый запрос падает с «unsupported protocol scheme». Ошибка молчаливая и
// повторяется на всём парке, поэтому проще достроить адрес, чем ловить её.
//
// Без схемы используется HTTP и порт 8765. Для явно указанного HTTPS без
// порта сохраняется стандартный порт 443.
func normalizeServerURL(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, "/") // иначе в пути получится двойной слеш
	if s == "" {
		return "http://127.0.0.1:8765"
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s // не разобрали — оставляем как есть, ошибка вылезет при запросе
	}
	if u.Port() == "" && u.Scheme != "https" {
		u.Host = net.JoinHostPort(u.Hostname(), "8765")
	}
	return u.String()
}

// Заголовки протокола. Токен по сети не передаётся — он лишь ключ HMAC,
// а сервер выбирает ключ по идентификатору устройства.
const (
	hdrDevice = "X-Agent-Device"
	hdrEnroll = "X-Agent-Enroll"
	hdrSig    = "X-Agent-Signature"
)

// maxRespBytes — потолок ответа сервера, чтобы подставной сервер не выел память.
const maxRespBytes = 4 << 20

// Клиент поддерживает HTTP и HTTPS. HTTPS проверяет сертификат по системному
// хранилищу доверия; HMAC дополнительно проверяет подписанные запросы и ответы.
var httpClient = &http.Client{
	Timeout:       10 * time.Second,
	Transport:     directAgentTransport(),
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Agent traffic targets the configured LAN server. Console proxy variables
// must not route signed heartbeat or package requests to an office proxy.
func directAgentTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return t
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func statePath() string { return filepath.Join(exeDir(), "agent_state.json") }

type agentState struct {
	DeviceID     int64  `json:"device_id"`     // идентификатор устройства на сервере
	DeviceToken  string `json:"device_token"`  // персональный токен, выданный сервером
	LastSoftware string `json:"last_software"` // когда последний раз слали инвентарь ПО
	LastServices string `json:"last_services"` // когда последний раз слали список служб
	LastAutoruns string `json:"last_autoruns"` // когда последний раз слали автозагрузку
	LastSchTasks string `json:"last_schtasks"` // когда последний раз слали задачи планировщика
	LastDisks    string `json:"last_disks"`    // когда последний раз слали здоровье дисков (SMART)
}

// deviceToken/deviceID — реквизиты, выданные сервером при регистрации.
var (
	deviceToken  string
	deviceID     int64
	credentialMu sync.RWMutex
)

func setAgentIdentity(key string, id int64) {
	credentialMu.Lock()
	deviceToken, deviceID = key, id
	credentialMu.Unlock()
}
func agentIdentity() (string, int64) {
	credentialMu.RLock()
	defer credentialMu.RUnlock()
	return deviceToken, deviceID
}

// authKey возвращает ключ HMAC и заголовок, по которому сервер этот ключ найдёт.
// Пока устройство не зарегистрировано, работаем по enrollment-токену.
func authKey() (key, hdrName, hdrValue string) {
	credentialMu.RLock()
	defer credentialMu.RUnlock()
	if deviceToken != "" && deviceID > 0 {
		return deviceToken, hdrDevice, strconv.FormatInt(deviceID, 10)
	}
	return token, hdrEnroll, "1"
}

// sign — HMAC-SHA256 в hex; им подписывается запрос и проверяется ответ.
func sign(key string, data []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// newNonce — одноразовая метка запроса: вместе с timestamp не даёт повторно
// проиграть перехваченный запрос.
func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func loadState() agentState {
	var s agentState
	if b, err := os.ReadFile(statePath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveState(s agentState) error {
	return writeAgentState(statePath(), s)
}

func osName() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	default:
		return "Linux"
	}
}

func diskPath() string {
	if runtime.GOOS == "windows" {
		return envOr("SystemDrive", "C:") + "\\"
	}
	return "/"
}

func collectMetrics() map[string]any {
	host, _ := os.Hostname()
	cpuPct := 0.0
	if v, err := cpu.Percent(0, false); err == nil && len(v) > 0 {
		cpuPct = v[0]
	}
	ramPct := 0.0
	if vm, err := mem.VirtualMemory(); err == nil {
		ramPct = vm.UsedPercent
	}
	diskPct := 0.0
	if du, err := disk.Usage(diskPath()); err == nil {
		diskPct = du.UsedPercent
	}
	m := map[string]any{
		"hostname":      host,
		"os":            osName(),
		"cpu":           round1(cpuPct),
		"ram":           round1(ramPct),
		"disk":          round1(diskPct),
		"agent_version": agentVersion,
		"capabilities":  agentCapabilities(),
	}
	for k, v := range hardwareInfo() {
		m[k] = v
	}
	return m
}

// hwCache — характеристики железа кешируются (меняются редко; обновятся при перезапуске агента).
var hwCache map[string]any

// hardwareInfo собирает статичные характеристики: модель CPU, объём RAM/диска, версия ОС.
func hardwareInfo() map[string]any {
	if hwCache != nil {
		return hwCache
	}
	hw := map[string]any{}
	if ci, err := cpu.Info(); err == nil && len(ci) > 0 {
		hw["cpu_model"] = strings.TrimSpace(ci[0].ModelName)
	}
	if vm, err := mem.VirtualMemory(); err == nil && vm.Total > 0 {
		hw["ram_total_gb"] = int((vm.Total + (1<<30)/2) / (1 << 30)) // округление до ГБ
	}
	if du, err := disk.Usage(diskPath()); err == nil && du.Total > 0 {
		hw["disk_total_gb"] = int(du.Total / (1 << 30))
	}
	// Для версии ОС не нужны прочие данные host.Info, часть которых
	// может быть недоступна агенту с ограниченными правами.
	platform, _, version, _ := host.PlatformInformation()
	if strings.TrimSpace(platform) == "" || runtime.GOOS == "darwin" {
		platform = osName()
	}
	// В Windows название продукта уже содержит версию. Изменение формата
	// добавило бы в историю каждого ПК ложную запись о смене ОС.
	if runtime.GOOS != "windows" {
		platform += " " + version
	}
	hw["os_version"] = strings.TrimSpace(platform)
	hwCache = hw
	return hw
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }

// psUTF8 заставляет PowerShell выводить UTF-8. Без этого на русской Windows вывод
// идёт в OEM-кодировке (cp866) и кириллица ломается при чтении как UTF-8 (→ «�»).
const psUTF8 = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"

// runPS выполняет PowerShell-скрипт и возвращает stdout в UTF-8 (BOM убран).
func runPS(script string) ([]byte, bool) {
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psUTF8+script)
	hideWindow(cmd) // без видимого окна PowerShell
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return bytes.TrimPrefix(out.Bytes(), []byte{0xEF, 0xBB, 0xBF}), true
}

func post(path string, payload map[string]any) (int, []byte, error) {
	payload["timestamp"] = time.Now().UTC().Unix()
	payload["nonce"] = newNonce()
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", serverURL+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	key, hName, hValue := authKey()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hName, hValue)
	req.Header.Set(hdrSig, sign(key, b))

	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes))
	// Ответ сервера тоже подписан. Без этой проверки любой, кто ответит за
	// сервер, смог бы выдать агенту задачу на установку своего пакета.
	if resp.StatusCode == http.StatusOK &&
		!hmac.Equal([]byte(resp.Header.Get(hdrSig)), []byte(sign(key, body))) {
		return resp.StatusCode, nil, errors.New("неверная подпись ответа сервера")
	}
	return resp.StatusCode, body, nil
}

const (
	// pollInterval — шаг основного цикла: сбор метрик и опрос очереди задач.
	// Заодно это и частота, с которой сервер видит агента на связи, — признак
	// «онлайн» опирается на любой запрос, а не только на heartbeat.
	pollInterval = 15 * time.Second
	// maxHeartbeat — максимум без heartbeat при стабильной нагрузке. Управляет
	// только частотой записи метрик: на определение online/offline не влияет.
	maxHeartbeat = 300 * time.Second
)

// bigChange — заметное изменение нагрузки (>=15 п.п. по любому из CPU/RAM/Disk или >=80%).
func bigChange(cur, prev map[string]any) bool {
	if prev == nil {
		return true
	}
	for _, k := range []string{"cpu", "ram", "disk"} {
		c, _ := cur[k].(float64)
		p, _ := prev[k].(float64)
		if c >= 80 {
			return true
		}
		if d := c - p; d >= 15 || d <= -15 {
			return true
		}
	}
	return false
}

// inventoryRetry — через сколько повторить часть инвентаря, которую сервер не
// принял. Сбор идёт через PowerShell и стоит секунд процессорного времени,
// поэтому долбиться каждые 15 секунд нельзя.
const inventoryRetry = 15 * time.Minute

// sendInventory отправляет часть инвентаря и говорит, принял ли её сервер.
//
// Раньше успехом считалось отсутствие ошибки связи: отказ сервера (например,
// «устройство уже зарегистрировано» или временная 5xx при перезапуске) выглядел
// как успешная отправка. Агент писал в журнал «отправлено», помечал инвентарь
// сданным и молчал до суток, хотя на сервере не появлялось ничего.
func sendInventory(path, label string, payload map[string]any, n int) bool {
	code, body, err := post(path, payload)
	switch {
	case err != nil:
		log.Printf("%s — ошибка связи: %v", label, err)
		return false
	case code < 200 || code >= 300:
		rejects.report(label, code, string(body))
		return false
	}
	log.Printf("%s: %d", label, n)
	return true
}

// attemptStamp возвращает отметку времени для состояния агента: при успехе —
// текущее время (следующая отправка через полный интервал), при неудаче —
// сдвинутое так, чтобы повтор пришёлся через inventoryRetry.
//
// Время пишется в UTC, потому что due*-проверки читают его через time.Parse без
// зоны, то есть как UTC. Раньше здесь писалось локальное время, и на любом поясе
// кроме UTC все интервалы инвентаря уезжали на величину смещения: в Москве
// (UTC+3) агент отправлял инвентарь на три часа позже положенного.
func attemptStamp(ok bool, interval time.Duration) string {
	if ok {
		return time.Now().UTC().Format(stateTimeLayout)
	}
	return time.Now().UTC().Add(-interval + inventoryRetry).Format(stateTimeLayout)
}

// stateTimeLayout — формат отметок в agent_state.json (UTC, без зоны).
const stateTimeLayout = "2006-01-02 15:04:05"

// dueSoftware — пора ли слать инвентарь ПО (раз в сутки).
func dueSoftware(last string) bool {
	if last == "" {
		return true
	}
	t, err := time.Parse(stateTimeLayout, last)
	return err != nil || time.Since(t) >= 24*time.Hour
}

// dueServices — пора ли слать список служб (раз в 6 часов).
func dueServices(last string) bool {
	if last == "" {
		return true
	}
	t, err := time.Parse(stateTimeLayout, last)
	return err != nil || time.Since(t) >= 6*time.Hour
}

// dueAutoruns — пора ли слать точки автозапуска (раз в час; чтение реестра дешёвое,
// а новая запись автозагрузки — сигнал закрепления вредоноса).
func dueAutoruns(last string) bool {
	if last == "" {
		return true
	}
	t, err := time.Parse(stateTimeLayout, last)
	return err != nil || time.Since(t) >= time.Hour
}

// dueSchTasks — пора ли слать задачи планировщика (раз в 6 часов; снапшот + диф
// ловит новые и перенацеленные задачи — классический способ закрепления).
func dueSchTasks(last string) bool {
	if last == "" {
		return true
	}
	t, err := time.Parse(stateTimeLayout, last)
	return err != nil || time.Since(t) >= 6*time.Hour
}

// dueDisks — пора ли слать здоровье дисков SMART (раз в 6 часов).
func dueDisks(last string) bool {
	if last == "" {
		return true
	}
	t, err := time.Parse(stateTimeLayout, last)
	return err != nil || time.Since(t) >= 6*time.Hour
}

func main() {
	// Флаг версии используется механизмом самообновления: скачанная сборка
	// запускается с ним как проверка, что файл рабочий, — только после этого
	// агент подменяет себя.
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(agentVersion)
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "-build-version" || os.Args[1] == "--build-version") {
		fmt.Println(edition.Name + " " + version.Full())
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "-edition" || os.Args[1] == "--edition") {
		fmt.Println(edition.ID)
		return
	}

	setInstalledDataDir()
	if handled, code := runUpdateHelperCommand(os.Args[1:]); handled {
		os.Exit(code)
	}
	loadSettings()

	// Самодиагностика: печатает, что настроено, доходит ли до сервера и что
	// соберётся с этой машины. Окно не закрывается, если запущено двойным
	// щелчком, — иначе вывод не успеть прочитать.
	if len(os.Args) > 1 && (os.Args[1] == "-check" || os.Args[1] == "--check") {
		code := runCheck()
		holdWindow()
		os.Exit(code)
	}

	install := flag.Bool("install", false,
		"установить агента службой")
	uninstall := flag.Bool("uninstall", false, "остановить и удалить службу агента")
	setup := flag.Bool("setup", false, "открыть мастер установки агента")
	transfer := flag.Bool("transfer", false, "перенести регистрацию на другой сервер с новым кодом")
	keepRegistration := flag.Bool("keep-registration", false, "сохранить регистрацию при смене адреса прежнего сервера")
	srv := flag.String("server", "", "адрес сервера, например http://192.168.1.10:8765")
	tok := flag.String("token", "", "enrollment-токен со страницы «Настройки» сервера")
	native := registerNativeFlags()
	flag.Parse()
	if handled, err := native(*srv, *tok, *transfer, *keepRegistration); handled {
		if err != nil {
			fmt.Println("ОШИБКА:", err)
			os.Exit(1)
		}
		return
	}

	switch {
	case *setup:
		if runtime.GOOS != "windows" {
			if *srv == "" {
				*srv, _ = wincon.AskLine("Адрес сервера: ")
			}
			if err := installAgent(*srv, *tok, *transfer, *keepRegistration); err != nil {
				fmt.Println("ОШИБКА:", err)
				os.Exit(1)
			}
			return
		}
		runInteractiveSetup()
		return
	case *install:
		if err := installAgent(*srv, *tok, *transfer, *keepRegistration); err != nil {
			fmt.Println("ОШИБКА:", err)
			holdWindow()
			os.Exit(1)
		}
		holdWindow()
		return
	case *uninstall:
		if err := uninstallAgent(); err != nil {
			fmt.Println("ОШИБКА:", err)
			holdWindow()
			os.Exit(1)
		}
		holdWindow()
		return
	}

	if runtime.GOOS != "windows" && (*srv != "" || *tok != "" || *transfer || *keepRegistration) {
		fmt.Println("Для сохранения адреса и регистрации укажите -configure или -install.")
		os.Exit(1)
	}
	// Запуск двойным щелчком: спрашиваем адрес и код вместо того, чтобы
	// закрыться с ошибкой в окне, которое человек не успевает прочитать.
	if flag.NFlag() == 0 && wincon.OwnsConsole() {
		runInteractiveSetup()
		return
	}

	// Служба запускается диспетчером служб; из консоли агент работает так же,
	// как раньше, — циклом до принудительной остановки.
	if winsvc.IsService() {
		startServiceLog() // у службы нет консоли: без этого падение не оставит следов
		// Ошибка уходит в журнал: у службы нет консоли, и это единственный след.
		// Диспетчеру о неудаче сообщает сам winsvc.Run.
		err := winsvc.Run(agentServiceName, func(stop <-chan struct{}) error { return run(stop) })
		if err != nil {
			log.Printf("служба остановлена с ошибкой: %v", err)
			os.Exit(1)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx.Done()); err != nil {
		fmt.Println("ОШИБКА:", err)
		holdWindow()
		os.Exit(1)
	}
}

// run — рабочий цикл агента. Возвращается, когда закрывается stop (у службы) —
// при запуске в терминале это происходит по SIGTERM или Ctrl+C.
//
// Отказ возвращается наверх, а не гасит процесс: под службой os.Exit не
// оставляет диспетчеру ни отчёта, ни причины — в журнале только
// «terminated unexpectedly», а действия восстановления дают цикл перезапусков.
func run(stop <-chan struct{}) error {
	if runtime.GOOS != "windows" {
		if !filepath.IsAbs(exeDir()) {
			return errors.New("RASADIX_AGENT_DIR должен быть абсолютным путём")
		}
		if err := os.MkdirAll(exeDir(), 0700); err != nil {
			return err
		}
		if settingsDenied {
			return errors.New("не удалось прочитать agent_config.json")
		}
		if _, _, err := readInstallIdentity(exeDir()); err != nil {
			return err
		}
	}
	log.Printf("Rasadix agent %s → %s (настройки: %s)", agentVersion, serverURL, settingsSource)
	cleanupOldBinary() // остаток прошлого самообновления
	st := loadState()
	setAgentIdentity(unprotectString(st.DeviceToken), st.DeviceID)
	if deviceToken == "" && token == "" {
		// Ключ сам не появится: перезапуск службы ничего не изменит.
		return winsvc.Permanent(errors.New("не задан ключ регистрации: настройте агент или задайте NETADMIN_SERVER_URL и NETADMIN_AGENT_TOKEN"))
	}
	var lastSent map[string]any
	var lastHB time.Time
	var lastStatus agentstatus.Status
	jobs, err := taskrun.Open(filepath.Join(exeDir(), "agent_task.json"), runTaskContext)
	if err != nil {
		return winsvc.Permanent(fmt.Errorf("журнал задач: %w", err))
	}
	defer jobs.Close()
	taskContext, stopTasks := context.WithCancel(context.Background())
	defer stopTasks()
	// A signed heartbeat controls the worker lifecycle. Reading logs still
	// requires an independent fresh signed policy over native HTTPS.
	var stopEvents func()
	defer func() {
		if stopEvents != nil {
			stopEvents()
		}
	}()
	defer func() {
		stopTasks()
		jobs.Cancel()
		deadline := time.Now().Add(3 * time.Second)
		for jobs.Record != nil && jobs.Record.Phase == "running" && time.Now().Before(deadline) {
			if jobs.Collect() {
				_ = jobs.Save()
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	var failures int
	for {
		metrics := collectMetrics()
		// адаптивный heartbeat: шлём при заметном изменении или не реже maxHeartbeat
		if lastSent == nil || time.Since(lastHB) >= maxHeartbeat || bigChange(metrics, lastSent) {
			status, body, err := post("/api/agent-heartbeat", metrics)
			if err != nil || status == 429 || status >= 500 {
				failures = min(failures+1, 4)
				lastSent = nil
			} else {
				failures = 0
			}
			lastStatus.ServerURL, lastStatus.Version = serverURL, agentVersion
			lastStatus.DeviceID, lastStatus.ProcessID = deviceID, os.Getpid()
			lastStatus.AttemptAt = time.Now().UTC()
			lastStatus.LastError = ""
			if err != nil {
				lastStatus.LastError = "нет связи с сервером: " + err.Error()
			} else if status != http.StatusOK {
				lastStatus.LastError = heartbeatRejection(status, body)
			}
			switch {
			case err != nil:
				rejects.reportOnce("net|"+err.Error(), "нет связи с сервером: "+err.Error())
			case status == 401:
				if deviceToken != "" {
					log.Println("токен отозван — перерегистрация по enrollment-токену")
					setAgentIdentity("", 0)
					st.DeviceToken, st.DeviceID = "", 0
					saveState(st)
				} else {
					rejects.report("heartbeat", status, "неверный enrollment-токен")
				}
			case status == 409:
				rejects.report("heartbeat", status, "устройство уже зарегистрировано")
			case status == 200:
				var resp struct {
					SIEM     *bool  `json:"siem"`
					Token    string `json:"token"`
					DeviceID int64  `json:"device_id"`
				}
				if err := json.Unmarshal(body, &resp); err != nil {
					lastStatus.LastError = "сервер вернул некорректный ответ регистрации"
					log.Print(lastStatus.LastError)
					break
				}
				if resp.Token != "" && resp.Token != deviceToken {
					if resp.DeviceID <= 0 {
						lastStatus.LastError = "сервер не выдал идентификатор устройства; регистрация не подтверждена"
						break
					}
					setAgentIdentity(resp.Token, resp.DeviceID)
					st.DeviceToken = protectString(resp.Token) // DPAPI на Windows
					st.DeviceID = resp.DeviceID
					log.Println("получен персональный токен устройства")
				}
				if deviceID <= 0 || deviceToken == "" {
					lastStatus.LastError = "сервер не подтвердил персональную регистрацию устройства"
					break
				}
				if err := saveState(st); err != nil {
					lastStatus.LastError = "сервер принял данные, но регистрация не сохранена на диске; проверьте права и свободное место, затем регистрацию ПК на сервере"
					log.Printf("сохранение регистрации: %v", err)
					lastSent = nil // retry persistence on the next heartbeat
					break
				}
				clearEnrollToken() // durable personal state exists before erasing enrollment
				rejects.clear()    // связь есть — прошлые жалобы неактуальны
				// Servers predating the mode switch omit this field.
				enabled := edition.Events && (resp.SIEM == nil || *resp.SIEM)
				if enabled && stopEvents == nil {
					workerCtx, cancel := context.WithCancel(taskContext)
					wait := startEventWorker(workerCtx)
					stopEvents = func() { cancel(); wait() }
				} else if !enabled && stopEvents != nil {
					stopEvents()
					stopEvents = nil
				}
				lastSent = metrics
				lastHB = time.Now()
				lastStatus.DeviceID = deviceID
				lastStatus.HeartbeatAt = lastStatus.AttemptAt
				log.Println("heartbeat:", metrics["hostname"], metrics["cpu"], metrics["ram"], metrics["disk"])
			default:
				// Прежде всё, кроме 401/409/200, проваливалось мимо switch без
				// единого слова в журнале. Самый частый случай — 403 «bad
				// signature», когда enrollment-токен агента разошёлся с токеном
				// сервера (например, config.json пересоздали). В логе тогда были
				// видны только отказы инвентаря, и выглядело это так, будто
				// heartbeat работает, а не принимается один лишь инвентарь.
				rejects.report("heartbeat", status, string(body))
			}
			if err := agentstatus.Save(exeDir(), lastStatus); err != nil {
				log.Printf("не удалось записать результат проверки подключения: %v", err)
			}
		}
		delay := pollInterval
		if failures > 0 {
			// Avoid a synchronized reconnect storm after a server restart.
			delay = pollInterval << (failures - 1)
			delay += time.Duration(jitter.Int64N(int64(delay / 4)))
		} else {
			flushUpdateResult()
		}
		if failures == 0 && deviceToken != "" && deviceID > 0 && !lastHB.IsZero() {
			reportInventory(&st, stop)
			pumpTasks(taskContext, jobs)
		}

		// Пауза до следующего круга. Служба должна останавливаться сразу, а не
		// досыпать свои 15 секунд: Windows ждёт ответа ограниченное время и
		// иначе пишет в журнал, что служба не отвечает.
		select {
		case <-stop:
			log.Println("остановка агента")
			return nil
		case <-time.After(delay):
		}
	}
}
