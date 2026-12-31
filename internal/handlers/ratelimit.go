package handlers

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxLoginFails = 5
	loginLockDur  = 5 * time.Minute
)

type loginAttempt struct {
	fails int
	until time.Time
	seen  time.Time // когда ключ трогали последний раз — для вытеснения
}

// Ключи лимитеров приходят извне: IP клиента и введённый логин. Без вытеснения
// карты растут неограниченно и сами становятся способом исчерпать память.
const (
	maxLimiterKeys = 10000
	limiterTTL     = 30 * time.Minute // заведомо больше срока блокировки
)

// rateLimiter — простой лимитер попыток входа по ключу (IP).
type rateLimiter struct {
	mu sync.Mutex
	m  map[string]*loginAttempt
}

func newRateLimiter() *rateLimiter { return &rateLimiter{m: map[string]*loginAttempt{}} }

// loginLimiter — лимитер веб-входа по IP; userLockout — блокировка по учётке.
var (
	loginLimiter = newRateLimiter()
	userLockout  = newRateLimiter()
)

// windowLimiter — счётчик «не больше max запросов за window» по ключу.
type windowLimiter struct {
	mu        sync.Mutex
	m         map[string]*winEntry
	max       int
	window    time.Duration
	nextSweep time.Time
}

type winEntry struct {
	count int
	reset time.Time
}

func newWindowLimiter(max int, window time.Duration) *windowLimiter {
	return &windowLimiter{m: map[string]*winEntry{}, max: max, window: window}
}

func (l *windowLimiter) allow(key string) bool {
	return l.retryAfter(key) == 0
}

// retryAfter consumes one request or returns the remaining wait. A full table
// never clears an active window. Sweep at most once per second under load.
func (l *windowLimiter) retryAfter(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if e := l.m[key]; e != nil && now.Before(e.reset) {
		if e.count >= l.max {
			return e.reset.Sub(now)
		}
		e.count++
		return 0
	}
	if !now.Before(l.nextSweep) {
		for k, e := range l.m {
			if !now.Before(e.reset) {
				delete(l.m, k)
			}
		}
		l.nextSweep = now.Add(time.Second)
	}
	if len(l.m) >= maxLimiterKeys && l.m[key] == nil {
		return l.nextSweep.Sub(now)
	}
	l.m[key] = &winEntry{count: 1, reset: now.Add(l.window)}
	return 0
}

// One set per router. Neither URL parameters nor device IDs become map keys.
// Keep agent traffic independent of UI polling and expensive manual actions.
type apiLimits struct {
	agents, reads, writes, events, search, scan, ping, archive *windowLimiter
}

func newAPILimits() apiLimits {
	minute := func(n int) *windowLimiter { return newWindowLimiter(n, time.Minute) }
	return apiLimits{
		agents: minute(120), reads: minute(1200), writes: minute(120), events: minute(600),
		search: minute(180), scan: minute(6), ping: minute(120), archive: minute(10),
	}
}

func (l apiLimits) forRequest(method, path string) *windowLimiter {
	switch path {
	case "/api/scan":
		return l.scan
	case "/api/ping":
		return l.ping
	case "/api/search":
		return l.search
	case "/api/diagnostics/archive":
		return l.archive
	}
	switch {
	case strings.HasPrefix(path, "/api/agent-"):
		return l.agents
	case strings.HasPrefix(path, "/events/api/"):
		return l.events
	case strings.HasPrefix(path, "/api/"):
		if method == http.MethodGet || method == http.MethodHead {
			return l.reads
		}
		return l.writes
	}
	return nil
}

// helpdeskLimiter — анти-спам портала заявок (по IP): не больше 5 заявок за 10 минут.
var helpdeskLimiter = newWindowLimiter(5, 10*time.Minute)

// trackLimiter — анти-перебор кодов заявок на странице отслеживания (по IP).
// Код заявки — единственное, что защищает чужое обращение от просмотра.
var trackLimiter = newWindowLimiter(30, 10*time.Minute)

// blockedFor возвращает остаток блокировки для ключа (0 — не заблокирован).
func (l *rateLimiter) blockedFor(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.m[key]
	if a == nil {
		return 0
	}
	if d := time.Until(a.until); d > 0 {
		return d
	}
	return 0
}

// fail регистрирует неудачную попытку; после maxLoginFails ставит блокировку.
func (l *rateLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.evict(now)
	a := l.m[key]
	if a == nil {
		a = &loginAttempt{}
		l.m[key] = a
	}
	a.seen = now
	a.fails++
	if a.fails >= maxLoginFails {
		a.until = now.Add(loginLockDur)
		a.fails = 0
	}
}

// evict убирает давно не встречавшиеся ключи. Вызывается под уже взятым мьютексом.
//
// Полный сброс при переполнении снял бы и действующие блокировки, но добраться
// до потолка непросто: неудачные попытки с одного адреса упираются в блокировку
// по IP, а доступ к серверу и так ограничен разрешёнными подсетями.
func (l *rateLimiter) evict(now time.Time) {
	if len(l.m) >= maxLimiterKeys {
		l.m = make(map[string]*loginAttempt, maxLimiterKeys/2)
		return
	}
	for k, a := range l.m {
		if now.Sub(a.seen) > limiterTTL && a.until.Before(now) {
			delete(l.m, k)
		}
	}
}

// reset снимает счётчик при успешном входе.
func (l *rateLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
