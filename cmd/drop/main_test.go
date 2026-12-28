package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestUploadFileRejectsMaliciousServerParams(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(tmp, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newClient("http://127.0.0.1:1", "tok")
	c.key = make([]byte, 32)

	cases := []struct {
		name string
		me   Me
	}{
		{"chunkSize=16 (divide by zero)", Me{ChunkSize: 16, MaxFile: 1 << 20}},
		{"chunkSize=0", Me{ChunkSize: 0, MaxFile: 1 << 20}},
		{"chunkSize=-100", Me{ChunkSize: -100, MaxFile: 1 << 20}},
		{"chunkSize=1024 (below min)", Me{ChunkSize: 1024, MaxFile: 1 << 20}},
		{"chunkSize=1GB (OOM)", Me{ChunkSize: 1 << 30, MaxFile: 1 << 30}},
		{"maxFile=0", Me{ChunkSize: 1 << 20, MaxFile: 0}},
		{"maxFile=-1", Me{ChunkSize: 1 << 20, MaxFile: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := uploadFile(c, tc.me, tmp)
			if err == nil {
				t.Fatalf("expected error for %+v, got nil", tc.me)
			}
		})
	}
}

func TestCallRejectsNonJSONAndCaptivePortal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		w.Write([]byte("<html><body>Captive Portal Login</body></html>"))
	}))
	defer srv.Close()

	c := newClient(srv.URL, "tok")
	if _, err := c.call("POST", "/api/text", map[string]string{"text": "x"}, nil); err == nil {
		t.Fatal("expected error when server returns 200 text/html")
	}
}

func TestGetFilesStopsOnNonDecreasingPagination(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"messages": []Message{{ID: 42, Kind: "text", Text: "x"}},
			"more":     true,
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("APPDATA", dir)
	if err := saveConfig(&Config{
		URL:   srv.URL,
		Token: "drp_test",
		Key:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}); err != nil {
		t.Fatal(err)
	}

	err := getFiles(1)
	if err == nil || !strings.Contains(err.Error(), "分页") {
		t.Fatalf("expected pagination error, got %v (calls=%d)", err, calls)
	}
	if calls > 3 {
		t.Fatalf("expected quick abort on repeated ID, got %d calls", calls)
	}
}

func TestTermSafeAndTermLineStripANSI(t *testing.T) {
	evil := "\x1b]52;c;ZWFzdGVy\x07\x1b[31mhello\u202eworld\x00\x1b[0m\nline2"
	gotSafe := termSafe(evil)
	if strings.ContainsRune(gotSafe, '\x1b') || strings.ContainsRune(gotSafe, '\u202e') || strings.ContainsRune(gotSafe, 0) {
		t.Fatalf("termSafe failed to strip dangerous chars: %q", gotSafe)
	}
	if !strings.Contains(gotSafe, "helloworld\nline2") {
		t.Fatalf("unexpected termSafe output: %q", gotSafe)
	}

	gotLine := termLine(evil, 100)
	if strings.ContainsAny(gotLine, "\x1b\r\n\t") || strings.ContainsRune(gotLine, '\u202e') {
		t.Fatalf("termLine leaked control/newline chars: %q", gotLine)
	}

	ae := &apiError{Status: 500, Msg: evil}
	if strings.ContainsRune(ae.Error(), '\x1b') || strings.ContainsRune(ae.Error(), '\n') {
		t.Fatalf("apiError.Error leaked escape/newline: %q", ae.Error())
	}
}

func TestSafeNameHardening(t *testing.T) {
	for _, reserved := range []string{"CON", "con.txt", "CONIN$", "CONOUT$", "CLOCK$", "LPT1.pdf", "aux"} {
		got := safeName(reserved)
		if !strings.HasPrefix(got, "file-") {
			t.Errorf("safeName(%q) = %q, want file- prefix", reserved, got)
		}
	}

	// Long multi-byte UTF-8 filename must stay <= 220 bytes and valid UTF-8.
	longCN := strings.Repeat("测试文件", 100) + ".txt"
	got := safeName(longCN)
	if len(got) > 220 {
		t.Errorf("safeName byte length = %d, want <= 220", len(got))
	}
	if !utf8.ValidString(got) {
		t.Errorf("safeName produced invalid UTF-8: %q", got)
	}

	// Trailing dot/space after truncation must be stripped.
	tricky := strings.Repeat("a", 179) + ".   "
	got2 := safeName(tricky)
	if strings.HasSuffix(got2, ".") || strings.HasSuffix(got2, " ") {
		t.Errorf("safeName left trailing dot/space: %q", got2)
	}
}

func TestNormalizeURLRejectsInsecureRemote(t *testing.T) {
	if _, err := normalizeURL("http://example.com"); err == nil {
		t.Fatal("expected http://example.com to be rejected")
	}
	if got, err := normalizeURL("http://127.0.0.1:8080/foo"); err != nil || got != "http://127.0.0.1:8080" {
		t.Fatalf("expected loopback http allowed, got %q err=%v", got, err)
	}
	if got, err := normalizeURL("drop.example.com"); err != nil || got != "https://drop.example.com" {
		t.Fatalf("expected default https, got %q err=%v", got, err)
	}
}

func TestFinalizeDownloadNoClobber(t *testing.T) {
	dir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origWD)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}

	// Pre-create target file to simulate concurrent appearance before finalize.
	if err := os.WriteFile("report.txt", []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := "report.txt.part"
	if err := os.WriteFile(tmp, []byte("new-download"), 0o600); err != nil {
		t.Fatal(err)
	}

	dst, err := finalizeDownload(tmp, "report.txt", "report.txt")
	if err != nil {
		t.Fatal(err)
	}
	if dst == "report.txt" {
		t.Fatal("finalizeDownload clobbered existing report.txt")
	}
	existing, _ := os.ReadFile("report.txt")
	if !bytes.Equal(existing, []byte("existing")) {
		t.Fatalf("existing file overwritten: %q", existing)
	}
	downloaded, _ := os.ReadFile(dst)
	if !bytes.Equal(downloaded, []byte("new-download")) {
		t.Fatalf("downloaded file contents wrong: %q", downloaded)
	}
}
