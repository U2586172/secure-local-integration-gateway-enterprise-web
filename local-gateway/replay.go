package main

import (
	"sync"
	"time"
)

// ReplayCache remembers token IDs already presented to this gateway until
// they expire. It is a local first line of defence; the enterprise server
// remains the authoritative record of consumed tokens.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewReplayCache() *ReplayCache {
	return &ReplayCache{seen: make(map[string]time.Time)}
}

// CheckAndAdd returns false if the ID was already used.
func (r *ReplayCache) CheckAndAdd(id string, expires time.Time, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, exp := range r.seen {
		if now.After(exp) {
			delete(r.seen, k)
		}
	}
	if _, ok := r.seen[id]; ok {
		return false
	}
	r.seen[id] = expires
	return true
}
