package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestApp(t *testing.T) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	// Isolate tests from real DROP_* environment variables.
	cfg := &Config{
		Addr:         ":8080",
		DataDir:      dir,
		CLIDir:       filepath.Join(dir, "cli"),
		FileTTL:      30 * 24 * time.Hour,
		TextTTL:      0,
		MaxFile:      20480 << 20,
		MinFree:      0,
		ChunkSize:    1 << 20, // 1 MB for fast tests
		ProxyHeader:  "X-Real-IP",
		TrustProxy:   []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
		TrustPrivate: true,
	}

	// Initialize account directly (avoid printing password to test stdout).
	pw := "test-password-123456"
	salt := make([]byte, 16)
	dataKey := make([]byte, 32)
	auth, kek, err := deriveKeys(pw, salt, minIter)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := sealEnvelope(kek, "wrap", dataKey)
	if err != nil {
		t.Fatal(err)
	}
	authB64 := base64.StdEncoding.EncodeToString(auth)
	authHash, ok := hashAuth(authB64)
	if !ok {
		t.Fatal("hashAuth failed")
	}

	a := &App{
		cfg:         cfg,
		hub:         NewHub(),
		filesDir:    filepath.Join(dir, "files"),
		tmpDir:      filepath.Join(dir, "tmp"),
		accountPath: filepath.Join(dir, "account.json"),
	}
	for _, d := range []string{a.filesDir, a.tmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.writeAccount(&Account{
		V: 2, AuthVersion: 1, Salt: base64.StdEncoding.EncodeToString(salt), Iter: minIter,
		AuthHash: authHash, Wrapped: base64.StdEncoding.EncodeToString(wrapped), Created: nowMs(),
	}); err != nil {
		t.Fatal(err)
	}
	if a.store, err = OpenStore(filepath.Join(dir, "messages.json")); err != nil {
		t.Fatal(err)
	}
	if a.sess, err = OpenSessions(filepath.Join(dir, "sessions.json")); err != nil {
		t.Fatal(err)
	}
	a.auth = NewAuth()
	a.ups = NewUploads(a.tmpDir)
	a.icons = buildIcons()
	if err := a.loadStatic(); err != nil {
		t.Fatal(err)
	}
	return a, authB64
}

func TestClientIPTrust(t *testing.T) {
	a, _ := newTestApp(t)

	// Public client trying to spoof X-Real-IP must be ignored.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:54321"
	r.Header.Set("X-Real-IP", "1.2.3.4")
	if got := a.clientIP(r); got != "203.0.113.5" {
		t.Fatalf("expected public remote addr 203.0.113.5, got %q", got)
	}

	// Trusted loopback proxy with valid X-Real-IP must be honoured.
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-Real-IP", "198.51.100.7")
	if got := a.clientIP(r); got != "198.51.100.7" {
		t.Fatalf("expected forwarded 198.51.100.7, got %q", got)
	}

	// Trusted proxy sending malformed header falls back to remote IP.
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-Real-IP", "not-an-ip\r\ninjected")
	if got := a.clientIP(r); got != "127.0.0.1" {
		t.Fatalf("expected fallback 127.0.0.1, got %q", got)
	}

	// DROP_TRUST_PROXY=none disables proxy header completely.
	p, priv, err := parseTrustProxy("none")
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.TrustProxy, a.cfg.TrustPrivate = p, priv
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	r.Header.Set("X-Real-IP", "198.51.100.7")
	if got := a.clientIP(r); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when proxy disabled, got %q", got)
	}
}

func TestPerIPRateLimit(t *testing.T) {
	a, _ := newTestApp(t)

	// Per-IP limit kicks in after loginMaxFails.
	for i := 0; i < loginMaxFails; i++ {
		if !a.auth.LoginAllowed("198.51.100.1") {
			t.Fatalf("should allow attempt %d", i)
		}
		a.auth.LoginFailed("198.51.100.1")
	}
	if a.auth.LoginAllowed("198.51.100.1") {
		t.Fatal("expected per-IP lockout")
	}
	// Failures spread over many IPs must not lock out anyone else (the owner).
	for i := 0; i < 200; i++ {
		a.auth.LoginFailed(fmt.Sprintf("203.0.113.%d", i))
	}
	if !a.auth.LoginAllowed("198.51.100.2") {
		t.Fatal("failures from other IPs locked out a fresh IP")
	}
	a.auth.LoginOK("198.51.100.1")
	if !a.auth.LoginAllowed("198.51.100.1") {
		t.Fatal("expected LoginOK to clear the IP's counter")
	}
}

// Abort (janitor, sign-out) must not wait for a slow client's in-flight chunk.
func TestAbortDoesNotWaitForSlowChunk(t *testing.T) {
	us := NewUploads(t.TempDir())
	u, err := us.Create("sid1", "dev1", 128, 64, 0, func() int64 { return 1 << 30 })
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	res := make(chan error, 1)
	go func() {
		defer pr.Close()
		_, err := u.WriteChunk(0, pr, 64)
		res <- err
	}()
	pw.Write(make([]byte, 10)) // writer is now mid-chunk, holding the read lock

	done := make(chan bool, 1)
	go func() { done <- us.Abort(u.ID, "sid1") }()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("abort failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Abort blocked on an in-flight chunk")
	}

	_, _ = pw.Write(make([]byte, 54))
	pw.Close()
	if err := <-res; err != errUploadClosed {
		t.Fatalf("writer after abort: got %v, want errUploadClosed", err)
	}
	for i := 0; i < 100; i++ { // file is removed once the writer leaves
		if _, err := os.Stat(u.path); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("upload file not removed after the writer finished")
}

func TestStoreIndexAndDeleteMany(t *testing.T) {
	p := filepath.Join(t.TempDir(), "messages.json")
	st, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := st.Add(Message{Kind: "file", File: &FileInfo{Key: "0123456789abcdef0123456789abcdef", Size: 100}, Created: 1})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := st.Add(Message{Kind: "file", File: &FileInfo{Key: "fedcba9876543210fedcba9876543210", Size: 200}, Created: 2})
	if err != nil {
		t.Fatal(err)
	}
	m3, err := st.Add(Message{Kind: "text", Text: "abc", Created: 3})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := st.FindKey(m1.File.Key); !ok || got.ID != m1.ID {
		t.Fatalf("FindKey failed: ok=%v got=%+v", ok, got)
	}
	removed, err := st.DeleteMany([]int64{m1.ID, m3.ID})
	if err != nil || len(removed) != 2 {
		t.Fatalf("DeleteMany failed: removed=%d err=%v", len(removed), err)
	}
	if _, ok := st.FindKey(m1.File.Key); ok {
		t.Fatal("expected deleted key to be removed from index")
	}
	if _, ok := st.FindKey(m2.File.Key); !ok {
		t.Fatal("expected remaining key to stay indexed")
	}
	// Re-open from disk and confirm persistence.
	st2, err := OpenStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := st2.FindKey(m2.File.Key); !ok || got.ID != m2.ID {
		t.Fatalf("reopened FindKey failed: ok=%v got=%+v", ok, got)
	}
}

func TestUploadsConcurrencyAndOwnership(t *testing.T) {
	us := NewUploads(t.TempDir())
	chunkSize := int64(64)
	totalSize := int64(64 * 4)

	// Atomic disk reservation should reject when free space is insufficient.
	if _, err := us.Create("sid1", "dev1", totalSize, chunkSize, 1000, func() int64 { return 500 }); err != errNoDiskSpace {
		t.Fatalf("expected errNoDiskSpace, got %v", err)
	}

	u, err := us.Create("sid1", "dev1", totalSize, chunkSize, 0, func() int64 { return 1 << 30 })
	if err != nil {
		t.Fatal(err)
	}
	// Another session must not see or abort sid1's upload.
	if us.GetForSession(u.ID, "sid2") != nil {
		t.Fatal("sid2 should not access sid1's upload")
	}
	if us.Abort(u.ID, "sid2") {
		t.Fatal("sid2 should not abort sid1's upload")
	}

	// Parallel chunk writes + concurrent Abort race test.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			data := bytes.Repeat([]byte{byte(idx + 1)}, int(chunkSize))
			n, err := u.WriteChunk(idx, bytes.NewReader(data), chunkSize)
			if err != nil || n != chunkSize {
				t.Errorf("chunk %d write failed: n=%d err=%v", idx, n, err)
			}
		}(i)
	}
	wg.Wait()

	taken, missing, found := us.Take(u.ID, "sid1")
	if !found || missing != 0 || taken == nil {
		t.Fatalf("Take failed: found=%v missing=%d taken=%v", found, missing, taken)
	}
	taken.f.Close()
	os.Remove(taken.path)

	// AbortSession cleans up active uploads for revoked sessions.
	u2, err := us.Create("sid_revoked", "dev", 32, 64, 0, func() int64 { return 1 << 30 })
	if err != nil {
		t.Fatal(err)
	}
	us.AbortSession("sid_revoked")
	if us.GetForSession(u2.ID, "sid_revoked") != nil {
		t.Fatal("expected upload to be aborted on session revocation")
	}
}

func TestHTTPFlowAndSecurityHeaders(t *testing.T) {
	a, authB64 := newTestApp(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	// Verify static page headers & strict CSP.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for k, want := range map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"Referrer-Policy":            "no-referrer",
		"X-Frame-Options":            "DENY",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Content-Security-Policy":    pageCSP,
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}

	// Login as CLI session #1.
	loginBody, _ := json.Marshal(map[string]string{"auth": authB64, "client": "cli", "device": "cli-box"})
	resp, err = http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("cli login failed: status=%v err=%v", resp.StatusCode, err)
	}
	var lr struct {
		SID   string `json:"sid"`
		Token string `json:"token"`
	}
	json.NewDecoder(resp.Body).Decode(&lr)
	resp.Body.Close()

	// Login as web session #2.
	loginWeb, _ := json.Marshal(map[string]string{"auth": authB64, "client": "web", "device": "browser"})
	resp, err = http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(loginWeb))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("web login failed: status=%v err=%v", resp.StatusCode, err)
	}
	cookies := resp.Cookies()
	resp.Body.Close()

	// Web cookie write WITHOUT X-Drop must be rejected with 403 (CSRF guard).
	req, _ := http.NewRequest("POST", srv.URL+"/api/text", bytes.NewReader([]byte(`{"text":"x"}`)))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Drop, got %d", resp.StatusCode)
	}

	// Web session renames CLI session (matching CLI's promise).
	req, _ = http.NewRequest("PATCH", srv.URL+"/api/sessions/"+lr.SID, bytes.NewReader([]byte(`{"name":"MacBook-CLI"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Drop", "1")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("rename session failed: status=%d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()
	if s, ok := a.sess.Get(lr.SID); !ok || s.Name != "MacBook-CLI" {
		t.Fatalf("expected renamed session, got ok=%v name=%q", ok, s.Name)
	}

	// CLI initiates upload, uploads 1 chunk, finishes, and retrieves ciphertext.
	doCLI := func(method, path string, body io.Reader, ctype string) *http.Response {
		r, _ := http.NewRequest(method, srv.URL+path, body)
		r.Header.Set("Authorization", "Bearer "+lr.Token)
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	resp = doCLI("POST", "/api/uploads", bytes.NewReader([]byte(`{"size":32}`)), "application/json")
	if resp.StatusCode != 201 {
		t.Fatalf("upload init status %d", resp.StatusCode)
	}
	var up struct {
		ID string `json:"id"`
	}
	json.NewDecoder(resp.Body).Decode(&up)
	resp.Body.Close()

	resp = doCLI("PUT", "/api/uploads/"+up.ID+"/0", bytes.NewReader(bytes.Repeat([]byte("A"), 32)), "application/octet-stream")
	if resp.StatusCode != 204 {
		t.Fatalf("upload chunk status %d", resp.StatusCode)
	}
	resp.Body.Close()

	env := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 32)...))
	finBody, _ := json.Marshal(map[string]string{"meta": env})
	resp = doCLI("POST", "/api/uploads/"+up.ID+"/finish", bytes.NewReader(finBody), "application/json")
	if resp.StatusCode != 201 {
		t.Fatalf("upload finish status %d", resp.StatusCode)
	}
	var msg Message
	json.NewDecoder(resp.Body).Decode(&msg)
	resp.Body.Close()

	// Idempotent finish retry must return the same message instead of 404.
	resp = doCLI("POST", "/api/uploads/"+up.ID+"/finish", bytes.NewReader(finBody), "application/json")
	if resp.StatusCode != 200 {
		t.Fatalf("idempotent upload finish status %d, want 200", resp.StatusCode)
	}
	var msgRetry Message
	json.NewDecoder(resp.Body).Decode(&msgRetry)
	resp.Body.Close()
	if msgRetry.ID != msg.ID || msgRetry.File.Key != msg.File.Key {
		t.Fatalf("idempotent finish returned %+v, want %+v", msgRetry, msg)
	}

	resp = doCLI("GET", "/f/"+msg.File.Key+"/x", nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("serveFile status %d", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("serveFile Cache-Control = %q, want private, no-store", cc)
	}
	gotBlob, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(gotBlob) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(gotBlob))
	}

	// Sweep expired message cleanly in batch.
	a.cfg.FileTTL = time.Millisecond
	time.Sleep(5 * time.Millisecond)
	a.sweep()
	if _, ok := a.store.Get(msg.ID); ok {
		t.Fatal("expected expired message to be swept")
	}
}

func TestStaticHashingAndVersionEvent(t *testing.T) {
	a, authB64 := newTestApp(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	if a.buildHash == "" {
		t.Fatal("expected non-empty buildHash")
	}

	// index.html must carry ?v=<hash> for css/js assets, drop-build meta, and no-cache.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	indexBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("index Cache-Control = %q, want no-cache", cc)
	}
	indexHTML := string(indexBytes)
	for _, want := range []string{
		`href="/app.css?v=` + a.static["app.css"].hash + `"`,
		`src="/shared.js?v=` + a.static["shared.js"].hash + `"`,
		`src="/app.js?v=` + a.static["app.js"].hash + `"`,
		`<meta name="drop-build" content="` + a.buildHash + `">`,
	} {
		if !strings.Contains(indexHTML, want) {
			t.Errorf("index.html missing %s", want)
		}
	}

	// sw.js must rewrite importScripts('/shared.js') with ?v=<hash> and stay no-cache.
	resp, err = http.Get(srv.URL + "/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	swBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("sw.js Cache-Control = %q, want no-cache", cc)
	}
	wantImport := "importScripts('/shared.js?v=" + a.static["shared.js"].hash + "')"
	if !strings.Contains(string(swBytes), wantImport) {
		t.Errorf("sw.js missing %s", wantImport)
	}

	// Versioned asset with matching ?v= gets immutable caching; unversioned or wrong ?v= stays no-cache.
	resp, err = http.Get(srv.URL + "/app.js?v=" + a.static["app.js"].hash)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("versioned app.js Cache-Control = %q, want immutable", cc)
	}
	resp, err = http.Get(srv.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("unversioned app.js Cache-Control = %q, want no-cache", cc)
	}
	resp, err = http.Get(srv.URL + "/sw.js?v=" + a.static["sw.js"].hash)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("sw.js with ?v= Cache-Control = %q, want no-cache", cc)
	}

	// Login and verify /api/me and /api/events expose buildHash.
	loginBody, _ := json.Marshal(map[string]string{"auth": authB64, "client": "web", "device": "browser"})
	resp, err = http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login failed: %v", err)
	}
	cookies := resp.Cookies()
	resp.Body.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/api/me failed: %v", err)
	}
	var me map[string]any
	json.NewDecoder(resp.Body).Decode(&me)
	resp.Body.Close()
	if me["build"] != a.buildHash {
		t.Fatalf("/api/me build = %v, want %q", me["build"], a.buildHash)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ = http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/events", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/api/events failed: %v", err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	var gotVerEvent, gotBuildData bool
	for i := 0; i < 6 && sc.Scan(); i++ {
		line := sc.Text()
		if line == "event: ver" {
			gotVerEvent = true
		}
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, a.buildHash) {
			gotBuildData = true
			break
		}
	}
	if !gotVerEvent || !gotBuildData {
		t.Fatalf("expected initial SSE ver event with buildHash %q, gotVerEvent=%v gotBuildData=%v", a.buildHash, gotVerEvent, gotBuildData)
	}
}

// Regression test for P1-1: concurrent old-password logins racing with password
// change must NEVER leave any surviving old-password session, and the owner's
// pre-change cookie must be rotated.
func TestPasswordChangeConcurrentLoginRace(t *testing.T) {
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(oldLogger)

	// Pre-compute new account params once to keep the test fast.
	salt := make([]byte, 16)
	newAuth, newKek, err := deriveKeys("new-password-123456", salt, minIter)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := sealEnvelope(newKek, "wrap", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}

	for _, distinctIPs := range []bool{true, false} {
		for it := 0; it < 3; it++ {
			a, oldAuthB64 := newTestApp(t)
			srv := httptest.NewServer(a.routes())

			body, _ := json.Marshal(map[string]string{"auth": oldAuthB64, "client": "web", "device": "owner"})
			resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(body))
			if err != nil || resp.StatusCode != 200 {
				t.Fatalf("owner login failed: err=%v resp=%v", err, resp)
			}
			oldOwnerCookies := resp.Cookies()
			resp.Body.Close()

			pwBody, _ := json.Marshal(map[string]any{
				"auth": oldAuthB64, "newAuth": base64.StdEncoding.EncodeToString(newAuth),
				"salt": base64.StdEncoding.EncodeToString(salt), "iter": minIter,
				"wrapped": base64.StdEncoding.EncodeToString(wrapped),
			})

			const attempts = 200
			type loginRes struct {
				status int
				token  string
			}
			results := make([]loginRes, attempts)
			var newOwnerCookies []*http.Cookie
			var changeStatus int
			var changeErr error
			var wg sync.WaitGroup
			start := make(chan struct{})

			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				time.Sleep(5 * time.Millisecond)
				preq, _ := http.NewRequest("POST", srv.URL+"/api/password", bytes.NewReader(pwBody))
				preq.Header.Set("Content-Type", "application/json")
				preq.Header.Set("X-Drop", "1")
				preq.Header.Set("X-Real-IP", "203.0.113.99")
				for _, c := range oldOwnerCookies {
					preq.AddCookie(c)
				}
				presp, err := http.DefaultClient.Do(preq)
				if err != nil {
					changeErr = err
					return
				}
				changeStatus = presp.StatusCode
				newOwnerCookies = presp.Cookies()
				io.Copy(io.Discard, presp.Body)
				presp.Body.Close()
			}()

			for i := 0; i < attempts; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					time.Sleep(time.Duration((i*7919)%15000) * time.Microsecond)
					b, _ := json.Marshal(map[string]string{"auth": oldAuthB64, "client": "cli", "device": fmt.Sprintf("atk-%d", i)})
					req, _ := http.NewRequest("POST", srv.URL+"/api/login", bytes.NewReader(b))
					req.Header.Set("Content-Type", "application/json")
					if distinctIPs {
						req.Header.Set("X-Real-IP", fmt.Sprintf("198.51.%d.%d", 10+it, i%250+1))
					}
					r, err := http.DefaultClient.Do(req)
					if err != nil {
						return
					}
					defer r.Body.Close()
					var lr struct {
						Token string `json:"token"`
					}
					json.NewDecoder(r.Body).Decode(&lr)
					results[i] = loginRes{r.StatusCode, lr.Token}
				}(i)
			}
			close(start)
			wg.Wait()

			if changeErr != nil || changeStatus != 200 {
				srv.Close()
				t.Fatalf("password change failed (distinct=%v it=%d): status=%d err=%v", distinctIPs, it, changeStatus, changeErr)
			}

			// Fresh old-password login must fail with 401.
			freshBody, _ := json.Marshal(map[string]string{"auth": oldAuthB64, "client": "cli", "device": "fresh"})
			freq, _ := http.NewRequest("POST", srv.URL+"/api/login", bytes.NewReader(freshBody))
			freq.Header.Set("Content-Type", "application/json")
			freq.Header.Set("X-Real-IP", "192.0.2.200")
			fresp, err := http.DefaultClient.Do(freq)
			if err != nil || fresp.StatusCode != 401 {
				srv.Close()
				t.Fatalf("fresh old-password login got status=%v err=%v, want 401", fresp, err)
			}
			fresp.Body.Close()

			// Zero old-password tokens may survive.
			for _, lr := range results {
				if lr.status != 200 || lr.token == "" {
					continue
				}
				req, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
				req.Header.Set("Authorization", "Bearer "+lr.token)
				rr, err := http.DefaultClient.Do(req)
				if err == nil {
					status := rr.StatusCode
					rr.Body.Close()
					if status != 401 {
						srv.Close()
						t.Fatalf("old-password session survived password change! status=%d", status)
					}
				}
			}

			// Owner's pre-change cookie must be rejected; rotated new cookie must work.
			oreq, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
			for _, c := range oldOwnerCookies {
				oreq.AddCookie(c)
			}
			oresp, err := http.DefaultClient.Do(oreq)
			if err != nil || oresp.StatusCode != 401 {
				srv.Close()
				t.Fatalf("owner's pre-change cookie still accepted! status=%v err=%v", oresp, err)
			}
			oresp.Body.Close()

			if len(newOwnerCookies) == 0 {
				srv.Close()
				t.Fatal("password change did not issue rotated cookie for owner")
			}
			nreq, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
			for _, c := range newOwnerCookies {
				nreq.AddCookie(c)
			}
			nresp, err := http.DefaultClient.Do(nreq)
			if err != nil || nresp.StatusCode != 200 {
				srv.Close()
				t.Fatalf("owner's rotated cookie rejected! status=%v err=%v", nresp, err)
			}
			nresp.Body.Close()
			srv.Close()
		}
	}
}

// Regression test for P1-2: reading DROP_DATA files (sessions.json, etc.) must
// not allow forging web cookies or CLI tokens, and legacy unhashed sessions
// must be dropped on load.
func TestBackupCannotForgeSessions(t *testing.T) {
	a, authB64 := newTestApp(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	// No secret.key should be created.
	if _, err := os.Stat(filepath.Join(a.cfg.DataDir, "secret.key")); !os.IsNotExist(err) {
		t.Fatalf("secret.key should not exist, err=%v", err)
	}

	// Log in with both web and CLI.
	webBody, _ := json.Marshal(map[string]string{"auth": authB64, "client": "web", "device": "victim-web"})
	resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(webBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("web login failed: %v", err)
	}
	webCookies := resp.Cookies()
	resp.Body.Close()

	cliBody, _ := json.Marshal(map[string]string{"auth": authB64, "client": "cli", "device": "victim-cli"})
	resp2, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(cliBody))
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("cli login failed: %v", err)
	}
	var cliLR struct {
		SID   string `json:"sid"`
		Token string `json:"token"`
	}
	json.NewDecoder(resp2.Body).Decode(&cliLR)
	resp2.Body.Close()

	// Verify /api/sessions does NOT leak tokenHash or authVersion.
	req, _ := http.NewRequest("GET", srv.URL+"/api/sessions", nil)
	for _, c := range webCookies {
		req.AddCookie(c)
	}
	sresp, err := http.DefaultClient.Do(req)
	if err != nil || sresp.StatusCode != 200 {
		t.Fatalf("/api/sessions failed: %v", err)
	}
	apiBody, _ := io.ReadAll(sresp.Body)
	sresp.Body.Close()
	if strings.Contains(string(apiBody), "tokenHash") || strings.Contains(string(apiBody), "authVersion") {
		t.Fatalf("/api/sessions leaked internal fields: %s", apiBody)
	}

	// Read sessions.json backup and verify stored tokenHash cannot be replayed
	// directly as a cookie or bearer token, nor via forged HMAC.
	raw, err := os.ReadFile(filepath.Join(a.cfg.DataDir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []sessionRecord
	if err := json.Unmarshal(raw, &recs); err != nil || len(recs) != 2 {
		t.Fatalf("parse sessions.json: err=%v len=%d", err, len(recs))
	}
	for _, r := range recs {
		if r.TokenHash == "" {
			t.Fatalf("session %s missing tokenHash", r.ID)
		}
		if strings.Contains(cliLR.Token, r.TokenHash) {
			t.Fatal("raw CLI token leaked into sessions.json")
		}
		// Try using stored hash directly as secret.
		if r.Kind == "web" {
			rq, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
			rq.AddCookie(&http.Cookie{Name: cookieName, Value: r.ID + "." + r.TokenHash})
			rr, _ := http.DefaultClient.Do(rq)
			rr.Body.Close()
			if rr.StatusCode != 401 {
				t.Fatalf("forged web cookie from tokenHash accepted: %d", rr.StatusCode)
			}
		} else {
			m := hmac.New(sha256.New, []byte("any-key-material"))
			m.Write([]byte("cli|" + r.ID))
			forged := "drp_" + r.ID + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
			for _, tok := range []string{"drp_" + r.ID + "." + r.TokenHash, forged} {
				rq, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
				rq.Header.Set("Authorization", "Bearer "+tok)
				rr, _ := http.DefaultClient.Do(rq)
				rr.Body.Close()
				if rr.StatusCode != 401 {
					t.Fatalf("forged CLI token accepted: %d", rr.StatusCode)
				}
			}
		}
	}

	// Legacy session records without tokenHash must be ignored when opening sessions.json.
	legacyPath := filepath.Join(t.TempDir(), "sessions.json")
	os.WriteFile(legacyPath, []byte(`[{"id":"0123456789abcdef0123456789abcdef","kind":"web","name":"old","created":1,"lastSeen":1,"renewed":1}]`), 0o600)
	ls, err := OpenSessions(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(ls.List()) != 0 {
		t.Fatalf("expected legacy unhashed session to be pruned, got %d", len(ls.List()))
	}
}

// Regression test for P2-1: atomic burst limiting, IPv6 /64 aggregation, and
// eviction instead of fail-open at maxTrackedIPs.
func TestRateLimitBurstIPv6AndEviction(t *testing.T) {
	a := NewAuth()

	// Concurrent burst from the same IP must not exceed loginMaxFails.
	var allowed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if a.BeginLogin("198.51.100.42") {
				allowed.Add(1)
				time.Sleep(10 * time.Millisecond)
				a.EndLogin("198.51.100.42", true, false)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := allowed.Load(); got != loginMaxFails {
		t.Fatalf("concurrent burst allowed %d attempts, want exactly %d", got, loginMaxFails)
	}
	if a.LoginAllowed("198.51.100.42") {
		t.Fatal("IP should be locked out after burst")
	}

	// IPv6 addresses in the same /64 must share one bucket.
	for i := 0; i < loginMaxFails; i++ {
		ip := fmt.Sprintf("2001:db8:abcd:1234::%x", i+1)
		if !a.BeginLogin(ip) {
			t.Fatalf("IPv6 attempt %d unexpectedly rejected", i)
		}
		a.EndLogin(ip, true, false)
	}
	if a.BeginLogin("2001:db8:abcd:1234::ffff") {
		t.Fatal("IPv6 /64 rotation bypassed rate limit")
	}

	// Filling maxTrackedIPs must evict oldest entries rather than failing open.
	a2 := NewAuth()
	for i := 0; i < maxTrackedIPs+50; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255)
		a2.LoginFailed(ip)
	}
	target := "203.0.113.77"
	for i := 0; i < loginMaxFails; i++ {
		a2.LoginFailed(target)
	}
	if a2.LoginAllowed(target) {
		t.Fatal("rate limiter failed open when map reached maxTrackedIPs")
	}
}

// Regression test for P2-1/P3-7: JSON API requires application/json and /api/login
// rejects cross-site Sec-Fetch-Site requests.
func TestLoginCSRFAndContentTypeGuards(t *testing.T) {
	a, authB64 := newTestApp(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	body, _ := json.Marshal(map[string]string{"auth": authB64, "client": "web", "device": "dev"})

	// text/plain POST (cross-site form / simple fetch) must be rejected with 415
	// and must not increment failed login attempts.
	resp, err := http.Post(srv.URL+"/api/login", "text/plain", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain login status = %d, want 415", resp.StatusCode)
	}

	// Sec-Fetch-Site: cross-site must be rejected with 403.
	req, _ := http.NewRequest("POST", srv.URL+"/api/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site login status = %d, want 403", resp.StatusCode)
	}
}

// Regression test for P2-2: postText honors MinFree and listMessages bounds response size.
func TestTextMinFreeAndBoundedList(t *testing.T) {
	a, authB64 := newTestApp(t)
	srv := httptest.NewServer(a.routes())
	defer srv.Close()

	loginBody, _ := json.Marshal(map[string]string{"auth": authB64, "client": "cli", "device": "cli"})
	resp, err := http.Post(srv.URL+"/api/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login failed: %v", err)
	}
	var lr struct {
		Token string `json:"token"`
	}
	json.NewDecoder(resp.Body).Decode(&lr)
	resp.Body.Close()

	// Set impossibly high MinFree to verify postText refuses with 507.
	a.cfg.MinFree = 1 << 60
	env := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 40)...))
	tb, _ := json.Marshal(map[string]string{"text": env})
	req, _ := http.NewRequest("POST", srv.URL+"/api/text", bytes.NewReader(tb))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("postText with low disk got %d, want 507", resp.StatusCode)
	}

	// Verify ListBounded splits large payloads cleanly.
	a.cfg.MinFree = 0
	for i := 0; i < 5; i++ {
		if _, err := a.store.Add(Message{Kind: "text", Text: strings.Repeat("A", 1000), Created: int64(i + 1)}); err != nil {
			t.Fatal(err)
		}
	}
	ms, more := a.store.ListBounded(0, 0, 50, 2600)
	if len(ms) != 2 || !more {
		t.Fatalf("ListBounded(before) = len %d more=%v, want len 2 more=true", len(ms), more)
	}
	if ms[0].ID != 4 || ms[1].ID != 5 {
		t.Fatalf("ListBounded(before) IDs = [%d, %d], want [4, 5]", ms[0].ID, ms[1].ID)
	}
	ms2, more2 := a.store.ListBounded(0, 1, 50, 2600)
	if len(ms2) != 2 || !more2 || ms2[0].ID != 2 || ms2[1].ID != 3 {
		t.Fatalf("ListBounded(after) = %+v more=%v, want IDs [2, 3] more=true", ms2, more2)
	}
}

type blockingReader struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingReader) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return 0, io.EOF
}

// Regression test for P2-3: per-session upload limit, draining reservation held
// until in-flight writer exits, and SSE per-session stream cap.
func TestUploadLimitsDrainingReserveAndSSECap(t *testing.T) {
	us := NewUploads(t.TempDir())
	for i := 0; i < maxPendingPerSession; i++ {
		if _, err := us.Create("sid1", "dev1", 64, 64, 0, func() int64 { return 1 << 30 }); err != nil {
			t.Fatalf("upload %d failed: %v", i, err)
		}
	}
	if _, err := us.Create("sid1", "dev1", 64, 64, 0, func() int64 { return 1 << 30 }); err != errTooManyUploads {
		t.Fatalf("expected errTooManyUploads past per-session cap, got %v", err)
	}
	// Another session can still upload.
	u2, err := us.Create("sid2", "dev2", 128, 64, 0, func() int64 { return 1 << 30 })
	if err != nil {
		t.Fatalf("sid2 upload failed: %v", err)
	}
	us.AbortSession("sid1")

	// Start a blocked write on u2, abort it, and confirm Reserved() stays >= 128 until writer exits.
	br := &blockingReader{entered: make(chan struct{}), release: make(chan struct{})}
	doneWrite := make(chan error, 1)
	go func() {
		_, err := u2.WriteChunk(0, br, 64)
		doneWrite <- err
	}()
	<-br.entered
	if !us.Abort(u2.ID, "sid2") {
		t.Fatal("abort u2 failed")
	}
	if res := us.Reserved(); res < 128 {
		t.Fatalf("expected draining reservation >= 128 while writer active, got %d", res)
	}
	close(br.release)
	if err := <-doneWrite; err != errUploadClosed {
		t.Fatalf("expected errUploadClosed, got %v", err)
	}
	for i := 0; i < 100 && us.Reserved() != 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if res := us.Reserved(); res != 0 {
		t.Fatalf("expected reservation 0 after draining finished, got %d", res)
	}

	// SSE per-session cap.
	h := NewHub()
	var chs []chan []byte
	for i := 0; i < maxSSEPerSession; i++ {
		ch, err := h.Subscribe("sid1")
		if err != nil {
			t.Fatalf("subscribe %d failed: %v", i, err)
		}
		chs = append(chs, ch)
	}
	if _, err := h.Subscribe("sid1"); err != errTooManyStreams {
		t.Fatalf("expected errTooManyStreams past per-session cap, got %v", err)
	}
	h.CloseAll()
	for _, ch := range chs {
		if _, ok := <-ch; ok {
			t.Fatal("expected CloseAll to close subscriber channel")
		}
	}
}

// Regression test for P2-10: -reset must refuse to run while a server holds the
// data directory lock, without deleting existing data.
func TestDirLockBlocksOnlineReset(t *testing.T) {
	dir := t.TempDir()
	accPath := filepath.Join(dir, "account.json")
	if err := os.WriteFile(accPath, []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireDirLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{DataDir: dir}
	if err := initAccount(cfg, true); err == nil {
		lock.Release()
		t.Fatal("expected -reset to fail while data directory lock is held")
	}
	// Existing account.json must still be intact.
	if _, err := os.Stat(accPath); err != nil {
		lock.Release()
		t.Fatalf("account.json was deleted despite lock: %v", err)
	}
	lock.Release()
	// After releasing the lock, another lock succeeds cleanly.
	lock2, err := acquireDirLock(dir)
	if err != nil {
		t.Fatalf("re-acquiring released lock failed: %v", err)
	}
	lock2.Release()
}
