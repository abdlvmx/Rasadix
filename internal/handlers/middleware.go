package handlers

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const csrfCookie = "csrf"

// withRecover перехватывает панику в обработчике. Без него net/http гасит
// панику молча, обрывая соединение: пользователь видит пустую страницу,
// а в журнале не остаётся ни строчки — искать такой сбой потом нечем.
func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			// служебный сигнал net/http для намеренного обрыва — пропускаем дальше
			if v == http.ErrAbortHandler {
				panic(v)
			}
			log.Printf("паника при обработке %s %s: %v\n%s", r.Method, r.URL.Path, v, debug.Stack())
			http.Error(w, "внутренняя ошибка сервера", http.StatusInternalServerError)
		}()
		next.ServeHTTP(w, r)
	})
}

func randToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	// Всё своё (go:embed), внешних ресурсов нет.
	//
	// script-src без unsafe-inline: скрипты вынесены в /static, обработчики
	// в атрибутах заменены делегированием по data-атрибутам. Это главная часть
	// защиты — внедрённая разметка не сможет выполнить код.
	//
	// style-src оставляет unsafe-inline осознанно: в шаблонах больше двухсот
	// атрибутов style=", которые эта директива запрещает наравне с блоками
	// <style>. Переверстать их — работа несопоставимая с выигрышем: подмена
	// оформления не даёт выполнения кода, а вывод и без того экранируется.
	h.Set("Content-Security-Policy",
		"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
			"script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "+
			"base-uri 'none'; form-action 'self'; object-src 'none'")
}

// ensureCSRF возвращает CSRF-токен из cookie, создавая его при отсутствии.
func ensureCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && c.Value != "" {
		if r.TLS != nil {
			http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: c.Value, Path: "/", SameSite: http.SameSiteLaxMode, Secure: true})
		}
		return c.Value
	}
	tok := randToken()
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookie, Value: tok, Path: "/",
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})
	return tok
}

// csrfExempt — пути без CSRF-проверки. Остались только эндпоинты агента: он
// авторизуется подписью, а не cookie, и CSRF к нему неприменим. Вход и
// первичная настройка проверяются наравне с остальными формами — иначе с
// чужого сайта можно было бы залогинить пользователя в подставную учётку.
func csrfExempt(path string) bool {
	return strings.HasPrefix(path, "/api/agent-")
}

// csrfCtxKey — ключ, под которым CSRF-токен кладётся в контекст запроса.
type csrfCtxKey struct{}

// csrfToken достаёт токен, положенный middleware. Читать его из cookie самим
// нельзя: на первом визите cookie ещё только уходит в ответе, а в запросе её нет.
func csrfToken(r *http.Request) string {
	v, _ := r.Context().Value(csrfCtxKey{}).(string)
	return v
}

// demoBlocked сообщает, что запрос обращается к сети по-настоящему: активное
// сканирование, ping, скан портов и внеочередной опрос SNMP. Пассивные страницы
// и правки данных в демо работают как обычно — смотреть продукт это не мешает.
//
// Пути перечислены точно, а не по суффиксу: у агента есть свой /api/agent-tasks/poll,
// и он к сети смотрящего отношения не имеет.
func demoBlocked(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	p := r.URL.Path
	switch {
	case p == "/api/scan", p == "/api/ping":
		return true
	case strings.HasPrefix(p, "/devices/") && strings.HasSuffix(p, "/scan-ports"):
		return true
	case strings.HasPrefix(p, "/snmp/") && strings.HasSuffix(p, "/poll"):
		return true
	}
	return false
}

// withSecurity оборачивает роутер: ограничение по подсетям, security-заголовки
// и CSRF (double-submit).
func (a *App) withSecurity(next http.Handler) http.Handler {
	limits := newAPILimits()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w)
		if r.TLS != nil && a.HSTS.Value != "" {
			host := r.Host
			if name, _, err := net.SplitHostPort(host); err == nil {
				host = name
			}
			if strings.EqualFold(strings.TrimSuffix(host, "."), a.HSTS.Host) {
				w.Header().Set("Strict-Transport-Security", a.HSTS.Value)
			}
		}

		// Доступ ограничен разрешёнными подсетями при HTTP и HTTPS.
		// Проверка идёт до всего остального: обращение из чужой сети не должно
		// доходить ни до аутентификации, ни до публичного портала заявок.
		ip := clientIP(r)
		if !a.Allow.Allows(ip) {
			http.Error(w, "доступ из этой сети запрещён", http.StatusForbidden)
			return
		}

		// ограничение размера тела запроса (анти-DoS)
		bodyLimit := int64(1 << 20) // 1 МБ по умолчанию
		if r.URL.Path == "/api/agent-software" || r.URL.Path == "/api/agent-services" {
			// На серверах с тысячами пакетов снимок может превышать 1 МиБ.
			bodyLimit = 8 << 20
		}
		if r.URL.Path == "/api/ping" {
			bodyLimit = 4096
		}
		if r.URL.Path == "/packages/upload" {
			bodyLimit = packageUploadLimit
		}
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)

		if limit := limits.forRequest(r.Method, r.URL.Path); limit != nil {
			if wait := limit.retryAfter(ip); wait > 0 {
				seconds := (wait + time.Second - 1) / time.Second
				w.Header().Set("Retry-After", strconv.Itoa(int(seconds)))
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
		}

		// В демо-режиме активные действия в сети отключены. Обещание «ваша сеть
		// о запуске не узнает» напечатано в баннере и в README, а кнопки ping и
		// скана остаются на страницах: без этой проверки любопытное нажатие
		// разослало бы ICMP и ARP по настоящей подсети зрителя.
		if a.Demo && demoBlocked(r) {
			http.Error(w, "в демонстрационном режиме действия в сети отключены",
				http.StatusForbidden)
			return
		}

		cookieTok := ensureCSRF(w, r)
		// страницы входа и настройки идут без общего layout, поэтому токен
		// передаётся им через контекст, а не подставляется скриптом
		r = r.WithContext(context.WithValue(r.Context(), csrfCtxKey{}, cookieTok))

		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if !csrfExempt(r.URL.Path) {
				sent := r.Header.Get("X-CSRF-Token")
				if sent == "" {
					sent = r.FormValue("csrf_token")
				}
				if sent == "" || subtle.ConstantTimeCompare([]byte(sent), []byte(cookieTok)) != 1 {
					http.Error(w, "CSRF token invalid", http.StatusForbidden)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
