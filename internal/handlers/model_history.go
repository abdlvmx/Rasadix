//go:build !standard

package handlers

import (
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"
)

// In-process, per authenticated session and incident revision. No disk history.
type chatTurn struct {
	Question, Answer string
	Sources          []string
	Fingerprint      [32]byte `json:"-"`
}
type conversation struct {
	Turns      []chatTurn
	Updated    time.Time
	Generation uint64
}

var chats = struct {
	sync.Mutex
	items map[[32]byte]conversation
	next  uint64
}{items: make(map[[32]byte]conversation)}

func chatKey(values ...any) [32]byte {
	raw, _ := json.Marshal(values)
	return sha256.Sum256(raw)
}

func conversationFor(key [32]byte, clear bool) conversation {
	chats.Lock()
	defer chats.Unlock()
	var oldest [32]byte
	now := time.Now()
	first := now
	for k, c := range chats.items {
		if now.Sub(c.Updated) > 20*time.Minute {
			delete(chats.items, k)
			continue
		}
		if c.Updated.Before(first) {
			first = c.Updated
			oldest = k
		}
	}
	if clear {
		delete(chats.items, key)
		return conversation{}
	}
	if c, ok := chats.items[key]; ok {
		return c
	}
	if len(chats.items) >= 64 {
		delete(chats.items, oldest)
	}
	chats.next++
	c := conversation{Generation: chats.next, Updated: now}
	chats.items[key] = c
	return c
}

func rememberTurn(key [32]byte, generation uint64, t chatTurn) {
	chats.Lock()
	defer chats.Unlock()
	c, ok := chats.items[key]
	if !ok || c.Generation != generation {
		return
	}
	// Readers own snapshots of older slices, so never overwrite their elements.
	c.Turns = append(append([]chatTurn(nil), c.Turns[max(0, len(c.Turns)-5):]...), t)
	c.Updated = time.Now()
	chats.items[key] = c
}
