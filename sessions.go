package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var sidRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Session is one signed-in device: a browser (cookie) or a CLI (token).
// Deleting it signs that device out immediately. TokenHash and AuthVersion are
// persisted in sessions.json via sessionRecord but omitted from API responses.
type Session struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // "web" | "cli"
	Name        string `json:"name"`
	UA          string `json:"ua,omitempty"`
	IP          string `json:"ip,omitempty"`
	Created     int64  `json:"created"`
	LastSeen    int64  `json:"lastSeen"`
	Renewed     int64  `json:"renewed"` // when the cookie was last issued
	TokenHash   string `json:"-"`
	AuthVersion int64  `json:"-"`
}

type sessionRecord struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	UA          string `json:"ua,omitempty"`
	IP          string `json:"ip,omitempty"`
	Created     int64  `json:"created"`
	LastSeen    int64  `json:"lastSeen"`
	Renewed     int64  `json:"renewed"`
	TokenHash   string `json:"tokenHash"`
	AuthVersion int64  `json:"authVersion,omitempty"`
}

func toRecord(x *Session) sessionRecord {
	return sessionRecord{
		ID: x.ID, Kind: x.Kind, Name: x.Name, UA: x.UA, IP: x.IP,
		Created: x.Created, LastSeen: x.LastSeen, Renewed: x.Renewed,
		TokenHash: x.TokenHash, AuthVersion: x.AuthVersion,
	}
}

func fromRecord(r sessionRecord) *Session {
	return &Session{
		ID: r.ID, Kind: r.Kind, Name: r.Name, UA: r.UA, IP: r.IP,
		Created: r.Created, LastSeen: r.LastSeen, Renewed: r.Renewed,
		TokenHash: r.TokenHash, AuthVersion: r.AuthVersion,
	}
}

type Sessions struct {
	mu    sync.Mutex
	path  string
	m     map[string]*Session
	dirty bool // LastSeen/IP changes (or failed saves) are flushed periodically
}

func OpenSessions(path string) (*Sessions, error) {
	s := &Sessions{path: path, m: map[string]*Session{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []sessionRecord
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for _, r := range list {
		// Drop legacy pre-hash sessions so backups with secret.key cannot forge access.
		if r.TokenHash == "" || !sidRe.MatchString(r.ID) {
			s.dirty = true
			continue
		}
		s.m[r.ID] = fromRecord(r)
	}
	return s, nil
}

func (s *Sessions) saveLocked() error {
	list := make([]sessionRecord, 0, len(s.m))
	for _, x := range s.m {
		list = append(list, toRecord(x))
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.path, b); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

func (s *Sessions) Create(kind, name, ua, ip string, authVersion int64) (Session, string, error) {
	secret, err := newSessionSecret()
	if err != nil {
		return Session{}, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	id := randHex(16)
	x := &Session{
		ID: id, Kind: kind, Name: name, UA: ua, IP: ip,
		Created: now, LastSeen: now, Renewed: now,
		TokenHash: hashSessionSecret(kind, id, secret), AuthVersion: authVersion,
	}
	s.m[x.ID] = x
	if err := s.saveLocked(); err != nil {
		delete(s.m, x.ID)
		return Session{}, "", err
	}
	return *x, secret, nil
}

func (s *Sessions) Get(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.m[id]
	if !ok {
		return Session{}, false
	}
	return *x, true
}

func (s *Sessions) Touch(id, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x, ok := s.m[id]; ok {
		now := nowMs()
		if now-x.LastSeen > 60_000 || x.IP != ip {
			x.LastSeen, x.IP = now, ip
			s.dirty = true
		}
	}
}

func (s *Sessions) MarkRenewed(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x, ok := s.m[id]; ok {
		x.Renewed = nowMs()
		s.dirty = true
	}
}

func (s *Sessions) Rename(id, name string) (Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.m[id]
	if !ok {
		return Session{}, false, nil
	}
	old := x.Name
	x.Name = name
	if err := s.saveLocked(); err != nil {
		x.Name = old
		return Session{}, false, err
	}
	return *x, true, nil
}

// Delete removes sessions from memory immediately (fail-closed) and attempts
// to persist. On disk failure, dirty stays true so Flush retries later.
func (s *Sessions) Delete(ids ...string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var gone []string
	for _, id := range ids {
		if _, ok := s.m[id]; ok {
			delete(s.m, id)
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	s.dirty = true
	return gone, s.saveLocked()
}

// DeleteExcept atomically removes every session other than keepID.
func (s *Sessions) DeleteExcept(keepID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var gone []string
	for id := range s.m {
		if id != keepID {
			delete(s.m, id)
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	s.dirty = true
	return gone, s.saveLocked()
}

// RotateAndRevokeOthers atomically revokes every session except keepID,
// rotates keepID's secret token hash, and stamps keepID with newAuthVersion.
func (s *Sessions) RotateAndRevokeOthers(keepID string, newAuthVersion int64) (kept Session, newSecret string, removed []string, err error) {
	newSecret, err = newSessionSecret()
	if err != nil {
		return Session{}, "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.m {
		if id != keepID {
			delete(s.m, id)
			removed = append(removed, id)
		}
	}
	cur, ok := s.m[keepID]
	if !ok {
		s.dirty = true
		return Session{}, "", removed, errors.New("current session no longer exists")
	}
	now := nowMs()
	cur.TokenHash = hashSessionSecret(cur.Kind, cur.ID, newSecret)
	cur.AuthVersion = newAuthVersion
	cur.Renewed = now
	cur.LastSeen = now
	kept = *cur
	s.dirty = true
	err = s.saveLocked()
	return kept, newSecret, removed, err
}

func (s *Sessions) List() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Session, 0, len(s.m))
	for _, x := range s.m {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	return out
}

// Idle returns sessions unused for longer than d.
func (s *Sessions) Idle(d time.Duration) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := nowMs() - d.Milliseconds()
	var ids []string
	for id, x := range s.m {
		if x.LastSeen < cut {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Sessions) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.saveLocked()
}

func writeFileAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// cleanStaleTemps removes leftover temporary files in dir from prior crashes.
func cleanStaleTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".tmp") || strings.Contains(name, ".tmp-") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}
