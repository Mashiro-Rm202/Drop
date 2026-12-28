package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	cookieName = "drop_session"
	// Browsers cap cookie lifetime at 400 days; the cookie is reissued monthly
	// and a session unused for 400 days is dropped.
	cookieTTL   = 400 * 24 * time.Hour
	cookieRenew = 30 * 24 * time.Hour

	// Per-IP only: a global cap would let anyone lock the owner out, and the
	// password is stretched client-side so online guessing is hopeless anyway.
	loginWindow   = 15 * time.Minute
	loginMaxFails = 10
	maxTrackedIPs = 4096
)

// Auth handles session credential formatting/hashing and per-IP login rate
// limiting. Sessions hold only a one-way SHA-256 hash of a 256-bit random
// per-session secret, so a backup of DROP_DATA cannot forge live credentials.
type Auth struct {
	fmu   sync.Mutex
	fails map[string]*failRec
}

type failRec struct {
	n        int
	inflight int
	start    time.Time
}

func NewAuth() *Auth {
	return &Auth{fails: map[string]*failRec{}}
}

func newSessionSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashSessionSecret(kind, sid, secret string) string {
	h := sha256.New()
	h.Write([]byte(kind))
	h.Write([]byte{'|'})
	h.Write([]byte(sid))
	h.Write([]byte{'|'})
	h.Write([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func verifySessionSecret(kind, sid, secret, wantHash string) bool {
	if wantHash == "" {
		return false
	}
	got := hashSessionSecret(kind, sid, secret)
	return subtle.ConstantTimeCompare([]byte(got), []byte(wantHash)) == 1
}

func (a *Auth) CookieValue(sid, secret string) string { return sid + "." + secret }
func (a *Auth) TokenValue(sid, secret string) string  { return "drp_" + sid + "." + secret }

func parseCred(v string) (sid, secret string, ok bool) {
	sid, secret, ok = strings.Cut(v, ".")
	if !ok || !sidRe.MatchString(sid) {
		return "", "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(b) != 32 {
		return "", "", false
	}
	return sid, secret, true
}

func (a *Auth) ParseCookie(v string) (sid, secret string, ok bool) {
	return parseCred(v)
}

func (a *Auth) ParseToken(v string) (sid, secret string, ok bool) {
	v, ok = strings.CutPrefix(v, "drp_")
	if !ok {
		return "", "", false
	}
	return parseCred(v)
}

// rateLimitKey normalizes an IP for rate limiting, aggregating IPv6 addresses
// by their /64 prefix so rotating host bits cannot bypass per-IP limits.
func rateLimitKey(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (a *Auth) pruneLocked(now time.Time) {
	for k, r := range a.fails {
		if r.inflight == 0 && now.Sub(r.start) > loginWindow {
			delete(a.fails, k)
		}
	}
}

func (a *Auth) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	foundIdle := false
	for k, r := range a.fails {
		if r.inflight == 0 {
			if !foundIdle || r.start.Before(oldestTime) {
				oldestKey, oldestTime = k, r.start
				foundIdle = true
			}
		} else if !foundIdle && (oldestKey == "" || r.start.Before(oldestTime)) {
			oldestKey, oldestTime = k, r.start
		}
	}
	if oldestKey != "" {
		delete(a.fails, oldestKey)
	}
}

// BeginLogin atomically reserves one login attempt slot for ip so concurrent
// requests cannot burst past loginMaxFails before failures are recorded.
func (a *Auth) BeginLogin(ip string) bool {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	now := time.Now()
	a.pruneLocked(now)
	key := rateLimitKey(ip)
	r := a.fails[key]
	if r != nil {
		if now.Sub(r.start) > loginWindow {
			r.n = 0
			r.start = now
		}
		if r.n+r.inflight >= loginMaxFails {
			return false
		}
	} else {
		if len(a.fails) >= maxTrackedIPs {
			a.evictOldestLocked()
		}
		r = &failRec{start: now}
		a.fails[key] = r
	}
	r.inflight++
	return true
}

// EndLogin releases an attempt slot reserved by BeginLogin and records the
// outcome (failed password, successful auth, or aborted/non-auth error).
func (a *Auth) EndLogin(ip string, failed, ok bool) {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	now := time.Now()
	key := rateLimitKey(ip)
	r := a.fails[key]
	if r != nil && r.inflight > 0 {
		r.inflight--
	}
	if ok {
		if r != nil {
			if r.inflight == 0 {
				delete(a.fails, key)
			} else {
				r.n = 0
			}
		}
		return
	}
	if failed {
		if r == nil {
			a.pruneLocked(now)
			if len(a.fails) >= maxTrackedIPs {
				a.evictOldestLocked()
			}
			r = &failRec{start: now}
			a.fails[key] = r
		} else if r.n == 0 || now.Sub(r.start) > loginWindow {
			r.start = now
			r.n = 0
		}
		r.n++
		return
	}
	if r != nil && r.inflight == 0 && r.n == 0 {
		delete(a.fails, key)
	}
}

func (a *Auth) LoginAllowed(ip string) bool {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	now := time.Now()
	r := a.fails[rateLimitKey(ip)]
	if r == nil || now.Sub(r.start) > loginWindow {
		return true
	}
	return r.n+r.inflight < loginMaxFails
}

func (a *Auth) LoginFailed(ip string) {
	a.fmu.Lock()
	defer a.fmu.Unlock()
	now := time.Now()
	a.pruneLocked(now)
	key := rateLimitKey(ip)
	r := a.fails[key]
	if r == nil {
		if len(a.fails) >= maxTrackedIPs {
			a.evictOldestLocked()
		}
		r = &failRec{start: now}
		a.fails[key] = r
	} else if now.Sub(r.start) > loginWindow {
		r.start = now
		r.n = 0
	}
	r.n++
}

func (a *Auth) LoginOK(ip string) {
	a.fmu.Lock()
	key := rateLimitKey(ip)
	if r := a.fails[key]; r != nil {
		if r.inflight == 0 {
			delete(a.fails, key)
		} else {
			r.n = 0
		}
	}
	a.fmu.Unlock()
}
