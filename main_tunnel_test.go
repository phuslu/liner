package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// main registers the empty cron job after signal.Notify. Listener and tunnel
// logs alone don't guarantee that the subprocess can handle SIGTERM yet.
const mainSignalReady = "add cron job OK"

func TestMainHTTP3SIGTERM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cannot send SIGTERM on Windows")
	}
	if os.Getenv("LINER_TEST_HTTP3_MAIN") == "1" {
		cert := httptest.NewTLSServer(nil)
		cert.Close()
		pair := cert.TLS.Certificates[0]
		key := must(x509.MarshalPKCS8PrivateKey(pair.PrivateKey))
		f := must(createPrivateFile("entry.pem"))
		if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: key}); err != nil {
			t.Fatal(err)
		}
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		main()
		os.Exit(0)
	}

	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, must(os.Executable()), "-test.run=^TestMainHTTP3SIGTERM$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "LINER_TEST_HTTP3_MAIN=1", "LINER_UI_NOTIFY=0", "ENV=",
		"GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
	cmd.Stdin = strings.NewReader(`
global: {disable_geosite: true, log_to_stderr: true}
cron: [{spec: '@every 1h'}]
https:
  - http3_listen: ['127.0.0.1:0']
    server_name: ['entry.example']
    keyfile: entry.pem
    forward: {policy: bypass_auth}
`)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var collected strings.Builder
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			io.Copy(&collected, stderr)
			cmd.Wait()
		}
		if t.Failed() {
			t.Logf("entry subprocess logs:\n%s", collected.String())
		}
	}()
	logs := bufio.NewScanner(io.TeeReader(stderr, &collected))
	var addr string
	for {
		if !logs.Scan() {
			t.Fatal("entry did not register signal handlers")
		}
		if strings.Contains(logs.Text(), "liner listen and serve http3") {
			addr = regexp.MustCompile(`127\.0\.0\.1:\d+`).FindString(logs.Text())
		}
		if strings.Contains(logs.Text(), mainSignalReady) {
			break
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	d := &HTTP3Dialer{Host: "entry.example", Resolve: host, Port: port, Insecure: true}
	defer d.CloseIdleConnections()
	// Leave both ends of the CONNECT open until the entry shuts down.
	conn, err := d.DialContext(ctx, "tcp", upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	qctx := d.conn.Load().conn.Context()
	start := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-qctx.Done():
		cause := context.Cause(qctx)
		if e, ok := errors.AsType[*quic.ApplicationError](cause); !ok || !e.Remote || e.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) {
			t.Fatalf("expected peer CONNECTION_CLOSE(H3_NO_ERROR), got %v", cause)
		}
		t.Logf("received peer CONNECTION_CLOSE in %v", time.Since(start))
	case <-time.After(3 * time.Second):
		t.Error("HTTP/3 connection still open 3 seconds after SIGTERM")
	}
	for logs.Scan() {
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Fatalf("entry shutdown took %v", elapsed)
	}
}

func TestMainTunnelSIGTERM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cannot send SIGTERM on Windows")
	}
	if os.Getenv("LINER_TEST_TUNNEL_MAIN") == "1" {
		cert := httptest.NewTLSServer(nil)
		cert.Close()
		roots := x509.NewCertPool()
		roots.AddCert(cert.Certificate())
		x509.SetFallbackRoots(roots)
		main()
		os.Exit(0) // Don't let test teardown give the tunnel extra time to close.
	}

	console := testAdvertiseConsole(t)
	s := console.State
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	entry := netTestServer(s)
	server := &http3.Server{
		TLSConfig: cert.TLS.Clone(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Don't let a stream reset trigger a local close before the peer's
			// CONNECTION_CLOSE arrives. The entry still watches qconn.Context().
			entry.ServeHTTP(w, r.WithContext(context.WithoutCancel(r.Context())))
		}),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, TLSClientHelloInfoContextKey, &TLSClientInfo{ConnOps: &ConnOps{QuicConn: c}})
		},
	}
	go server.Serve(pc)
	defer server.Close()

	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	cfg := newNetConfig(t)
	cfg.Global.DisableGeosite = true
	cfg.Global.LogToStderr = true
	if err := json.Unmarshal([]byte(`[{"spec":"@every 1h"}]`), &cfg.Cron); err != nil {
		t.Fatal(err)
	}
	cfg.Https[0].Listen = nil
	cfg.Https[0].ServerName = []string{"child.example"}
	cfg.Dialer = map[string]string{
		"edge":   "http3://nas.liner:" + netTestToken + "@net.example.com:" + port + "?resolve=127.0.0.1",
		"legacy": "http://127.0.0.1", // Missing credentials: retries without dialing.
	}
	cfg.Tunnel = []TunnelConfig{
		{Dialer: "legacy", RemoteListen: []string{"127.0.0.1:22"}},
		{Dialer: "edge", RemoteListen: []string{".liner:22"}},
		{Dialer: "edge", RemoteListen: []string{"relay.liner:3129"}},
		{Dialer: "edge", RemoteListen: []string{"exit.liner:3128"}},
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestMainTunnelSIGTERM$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "LINER_TEST_TUNNEL_MAIN=1", "LINER_UI_NOTIFY=0", "ENV=",
		"GODEBUG="+os.Getenv("GODEBUG")+",x509usefallbackroots=1",
		"GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(data)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var collected strings.Builder
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			io.Copy(&collected, stderr)
			cmd.Wait()
		}
		if t.Failed() {
			t.Logf("tunnel subprocess logs:\n%s", collected.String())
		}
	}()
	// Assignments may arrive before or after signal registration. The entry
	// can publish a registration before the client accepts its assignment.
	logs := bufio.NewScanner(io.TeeReader(stderr, &collected))
	ready := false
	waitLog := func(message, listen string) {
		t.Helper()
		for logs.Scan() {
			line := logs.Text()
			if strings.Contains(line, mainSignalReady) {
				ready = true
			}
			if strings.Contains(line, message) && strings.Contains(line, listen) {
				return
			}
		}
		t.Fatalf("missing tunnel log: %s %s", message, listen)
	}
	for range 3 {
		waitLog("tunnel assigned", "")
	}
	if !ready {
		waitLog(mainSignalReady, "")
	}
	service := netTestWaitOnline(t, s)
	relay := netTestWaitRelay(t, s, nil)
	body := strings.Replace(advertiseBody(1, testDBRoute), testRelaySession, relay.relaySession, 1)
	consoleCheck(t, console, advertiseRequest("nas", body), 204)
	if (*s.learned.Load())["db"].registration != relay {
		t.Fatal("missing learned name before shutdown")
	}

	// Leave the exit tunnel in its real reconnect backoff during SIGTERM.
	for {
		if exit, ok := s.exits.Load("nas"); ok {
			exit.qconn.CloseWithError(0, "")
			break
		}
		if ctx.Err() != nil {
			t.Fatal("exit tunnel not registered")
		}
		runtime.Gosched()
	}
	waitLog("session ended", "exit.liner:3128")

	start := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(time.Second)
	for _, r := range []*netRegistration{service, relay} {
		select {
		case <-r.detached:
		case <-deadline:
			t.Fatalf("%s still online one second after SIGTERM", r.listen)
		}
		cause := context.Cause(r.qconn.Context())
		if e, ok := errors.AsType[*quic.ApplicationError](cause); !ok || !e.Remote || e.ErrorCode != 0 {
			t.Fatalf("%s: expected peer CONNECTION_CLOSE(0), got %v", r.listen, cause)
		}
	}
	if _, ok := (*s.learned.Load())["db"]; ok {
		t.Fatal("learned name survived relay shutdown")
	}
	t.Logf("entry withdrew both registrations and db in %v", time.Since(start))
	for logs.Scan() {
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Fatalf("shutdown took %v with legacy and backing-off tunnels", elapsed)
	}
}

func TestWaitNetTunnels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, last := make(chan struct{}), make(chan struct{})
		done := []<-chan struct{}{first, last}
		start := time.Now()
		if err := waitNetTunnels(ctx, done); err != nil || time.Since(start) != 0 {
			t.Fatalf("exit without cancellation: %v after %v", err, time.Since(start))
		}
		cancel()
		time.AfterFunc(750*time.Millisecond, func() { close(first) })
		if err := waitNetTunnels(ctx, done); err != context.DeadlineExceeded || time.Since(start) != time.Second {
			t.Fatalf("shared deadline: %v after %v", err, time.Since(start))
		}
	})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		first, last := make(chan struct{}), make(chan struct{})
		start := time.Now()
		time.AfterFunc(100*time.Millisecond, func() { close(first) })
		time.AfterFunc(250*time.Millisecond, func() { close(last) })
		if err := waitNetTunnels(ctx, []<-chan struct{}{first, last}); err != nil || time.Since(start) != 250*time.Millisecond {
			t.Fatalf("completed tunnels: %v after %v", err, time.Since(start))
		}
	})
}
