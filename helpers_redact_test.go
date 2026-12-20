package main

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/phuslu/log"
)

func TestHTTPHeaderMarshalLogObject(t *testing.T) {
	if got := redactHeader("Proxy-Authorization", ""); got != "" {
		t.Errorf("empty Proxy-Authorization logged as %q", got)
	}
	for _, key := range []string{"authorization", "PROXY-Authorization", "Cookie", "set-COOKIE", "X-LiNeR-JoIn-KeY"} {
		t.Run(key, func(t *testing.T) {
			h := http.Header{key: {"secret1", "secret2"}, "X-Test": {"one", "two"}}
			var buf bytes.Buffer
			logger := log.Logger{Writer: log.IOWriter{Writer: &buf}}
			logger.Info().Object("req_header", HTTPHeaderMarshalLogObject(h)).Msg("")
			check := func() {
				t.Helper()
				s := buf.String()
				if !strings.Contains(s, key) || strings.Contains(s, "secret") || strings.Count(s, "[redacted]") != 2 ||
					!strings.Contains(s, "one") || !strings.Contains(s, "two") {
					t.Errorf("unexpected headers: %s", s)
				}
			}
			check()
			buf.Reset()
			slog.New(slog.NewJSONHandler(&buf, nil)).Info("request", "req_header", HTTPHeaderMarshalLogObject(h))
			check()
			if !slices.Equal(h[key], []string{"secret1", "secret2"}) {
				t.Fatal("request headers changed")
			}
		})
	}
}

func TestRedactURL(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"https://user:@host", "https://user:[redacted]@host"},
		{"https://:pw@host", "https://:[redacted]@host"},
		{"https://host?flag&key&token=a=b", "https://host?flag&key&token=[redacted]"},
		{"https://user:p%40ss@host:443/path", "https://user:[redacted]@host:443/path"},
		{"http3://u:pw@host/?psk=a&x=a%20b&Password=b&TOKEN=c&key=d#f", "http3://u:[redacted]@host/?psk=[redacted]&x=a%20b&Password=[redacted]&TOKEN=[redacted]&key=[redacted]#f"},
		{"https://host?token=a&token=b&%6bey=c", "https://host?token=[redacted]&token=[redacted]&%6bey=[redacted]"},
		{"https://user@host/p%2f?q=one+two&monkey=3#f", "https://user@host/p%2f?q=one+two&monkey=3#f"},
		{"https://user:pw@host:bad?psk=secret", "[redacted]"},
	} {
		if got := redactURL(tt.in); got != tt.want {
			t.Errorf("redactURL(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNewConfigDecodeErrors(t *testing.T) {
	const secret = "ConfigPassword_DO_NOT_LOG"
	for _, tt := range []struct{ file, data, position, message string }{
		{"syntax.yaml", "dialer:\n  proxy: [" + secret, "2:10", "sequence end token"},
		{"type.yaml", "global:\n  dial_timeout: " + secret, "2:17", "cannot unmarshal"},
		{"tag.yaml", "global:\n  disable_ipv6: !!bool " + secret, "2:23", "cannot convert [redacted]"},
		{"overflow.yaml", "global:\n  dial_timeout: 18446744073709551615", "2:17", "cannot unmarshal [redacted]"},
		{"syntax.json", "{\n  \"dialer\": {\"proxy\": \"" + secret + "\"},\n}", "3:1", "invalid character"},
		{"eof.json", "{\n  \"dialer\": {\"proxy\": \"" + secret + "\"}\n  ", "3:2", "unexpected end of JSON input"},
		{"empty.json", "", "1:1", "unexpected end of JSON input"},
	} {
		t.Run(tt.file, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), tt.file)
			if err := os.WriteFile(name, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := NewConfig(name)
			if err == nil || !strings.HasPrefix(err.Error(), name+":"+tt.position+": "+tt.message) || strings.Contains(err.Error(), secret) {
				t.Fatalf("unexpected config error: %v", err)
			}
		})
	}
}

func TestNewConfigReadErrors(t *testing.T) {
	name := filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := NewConfig(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing file error, got %v", err)
	}
	if _, err := NewConfig(name + "?token=secret"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("unexpected path error: %v", err)
	}

	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	uri := strings.Replace(server.URL, "://", "://user:secret@", 1) + "/config.yaml?token=secret"
	if _, err := NewConfig(uri); err == nil || !strings.HasSuffix(err.Error(), "unexpected http status: 404") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("unexpected HTTP status error: %v", err)
	}
	if err := os.WriteFile(name, []byte("https://user:secret@host:bad/config.yaml?token=secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewConfig(name); err == nil || !strings.Contains(err.Error(), "invalid port") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("unexpected URL error: %v", err)
	}
}
