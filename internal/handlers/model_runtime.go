//go:build !standard

package handlers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/mem"
	"rasadix/internal/securityevents"
)

// Never use environment proxies or follow a redirect from the local runtime.
var loopbackModel = &http.Client{Transport: &http.Transport{MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func modelAdvice() string {
	m, err := mem.VirtualMemory()
	if err != nil {
		return "Объём памяти определить не удалось. Начните с компактной модели."
	}
	size := "1–3B"
	if m.Available >= 12<<30 {
		size = "7–8B"
	} else if m.Available >= 6<<30 {
		size = "3–4B"
	}
	return fmt.Sprintf("Память сервера · доступно %.1f из %.1f ГиБ. Ориентир для старта — модель %s в Q4. Учитывайте лимиты контейнера и размер контекста.", float64(m.Available)/(1<<30), float64(m.Total)/(1<<30), size)
}

func checkModel(ctx context.Context, c connectors) string {
	if !validModelPort(c.Port) || c.Model == "" {
		return "Сохраните порт и имя модели."
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+c.Port+"/v1/models", nil)
	if err != nil {
		return "Проверьте порт."
	}
	res, err := loopbackModel.Do(req)
	if err != nil {
		return "Локальный сервер не ответил. Проверьте запуск модели и порт."
	}
	defer res.Body.Close()
	var list struct{ Data []struct{ ID string } }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 256<<10)).Decode(&list) != nil {
		return "Сервис отвечает, но список /v1/models недоступен."
	}
	for _, item := range list.Data {
		if item.ID == c.Model {
			return "Модель найдена в списке локального сервера. Генерация не запускалась."
		}
	}
	return "Сервер доступен. Проверьте идентификатор модели — в списке его нет."
}

func askModel(ctx context.Context, client *http.Client, model, port string, messages []chatMessage) (string, error) {
	return generateAnswer(ctx, client, model, port, messages, nil)
}

func generateAnswer(ctx context.Context, client *http.Client, model, port string, messages []chatMessage, emit func(string) error) (string, error) {
	if !validModelPort(port) {
		return "", securityevents.ErrInvalid
	}
	body, err := json.Marshal(map[string]any{"model": model, "messages": messages, "stream": emit != nil, "temperature": 0.2, "max_tokens": 900})
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", "http://127.0.0.1:"+port+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", securityevents.ErrInvalid
	}
	if emit != nil && strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		return readModelStream(res.Body, emit)
	}
	data, err := readLimited(res.Body, 256<<10)
	if err != nil {
		return "", err
	}
	var response struct {
		Choices []struct {
			Message chatMessage
			Finish  string `json:"finish_reason"`
		}
	}
	if json.Unmarshal(data, &response) != nil || len(response.Choices) == 0 {
		return "", securityevents.ErrInvalid
	}
	if reason := response.Choices[0].Finish; reason != "" && reason != "stop" {
		return "", io.ErrUnexpectedEOF
	}
	answer := strings.TrimSpace(response.Choices[0].Message.Content)
	if answer == "" || len(answer) > 32000 {
		return "", securityevents.ErrInvalid
	}
	if emit != nil {
		err = emit(answer)
	}
	return answer, err
}

func readModelStream(r io.Reader, emit func(string) error) (string, error) {
	var answer strings.Builder
	scanner := bufio.NewScanner(io.LimitReader(r, 2<<20))
	for scanner.Scan() {
		raw, ok := strings.CutPrefix(scanner.Text(), "data:")
		if !ok {
			continue
		}
		raw = strings.TrimSpace(raw)
		if raw == "[DONE]" {
			if strings.TrimSpace(answer.String()) == "" {
				break
			}
			return answer.String(), nil
		}
		var event struct {
			Choices []struct {
				Delta  chatMessage
				Finish string `json:"finish_reason"`
			}
		}
		if json.Unmarshal([]byte(raw), &event) != nil {
			return "", securityevents.ErrInvalid
		}
		if len(event.Choices) == 0 {
			continue
		}
		if reason := event.Choices[0].Finish; reason != "" && reason != "stop" {
			return "", io.ErrUnexpectedEOF
		}
		token := event.Choices[0].Delta.Content
		if answer.Len()+len(token) > 32000 {
			return "", securityevents.ErrInvalid
		}
		if token != "" {
			answer.WriteString(token)
			if err := emit(token); err != nil {
				return "", err
			}
		}
		if event.Choices[0].Finish == "stop" && strings.TrimSpace(answer.String()) != "" {
			return answer.String(), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", io.ErrUnexpectedEOF
}
