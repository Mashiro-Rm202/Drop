package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

const (
	maxSSETotal      = 128
	maxSSEPerSession = 16
)

var errTooManyStreams = errors.New("too many active event streams")

// Hub fans out server-sent events. A subscriber that falls behind is
// disconnected; the client reconnects and catches up from its last ID.
type Hub struct {
	mu   sync.Mutex
	subs map[chan []byte]string // stream -> session ID
}

func NewHub() *Hub { return &Hub{subs: map[chan []byte]string{}} }

func (h *Hub) Subscribe(sid string) (chan []byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= maxSSETotal {
		return nil, errTooManyStreams
	}
	perSess := 0
	for _, existing := range h.subs {
		if existing == sid {
			perSess++
		}
	}
	if perSess >= maxSSEPerSession {
		return nil, errTooManyStreams
	}
	ch := make(chan []byte, 64)
	h.subs[ch] = sid
	return ch, nil
}

func (h *Hub) Unsubscribe(ch chan []byte) {
	h.mu.Lock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
	h.mu.Unlock()
}

func (h *Hub) Publish(event string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	frame := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", event, data))
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- frame:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// CloseSessions drops the live streams of signed-out sessions; their
// reconnect then fails with 401.
func (h *Hub) CloseSessions(ids ...string) {
	if len(ids) == 0 {
		return
	}
	gone := map[string]bool{}
	for _, id := range ids {
		gone[id] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch, sid := range h.subs {
		if gone[sid] {
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// CloseAll drops all active streams (used on graceful server shutdown).
func (h *Hub) CloseAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		delete(h.subs, ch)
		close(ch)
	}
}
