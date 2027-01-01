//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/phuslu/log"
	"golang.org/x/crypto/ssh"
)

func sshExecTestSession(t *testing.T, shell string, hasPty bool) *ssh.Session {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	h := &SshHandler{
		Config:    SshConfig{Shell: shell, Home: t.TempDir()},
		Logger:    log.Logger{Level: log.PanicLevel},
		sshConfig: &ssh.ServerConfig{NoClientAuth: true},
		shellPath: shell,
	}
	h.sshConfig.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			h.handleConn(context.Background(), conn)
		}
	}()
	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if hasPty {
		if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
			t.Fatal(err)
		}
	}
	return session
}

// sshExecTestWait returns the exit status, or fails when the session hangs.
func sshExecTestWait(t *testing.T, session *ssh.Session) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err := <-done:
		if exitErr, ok := errors.AsType[*ssh.ExitError](err); ok {
			return exitErr.ExitStatus()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	case <-time.After(15 * time.Second):
		t.Fatal("ssh session hangs")
		return -1
	}
}

func sshExecTestExpect(t *testing.T, r io.Reader, want string) string {
	t.Helper()
	found := make(chan string, 1)
	go func() {
		var sb strings.Builder
		b := make([]byte, 1024)
		for !strings.Contains(sb.String(), want) {
			n, err := r.Read(b)
			sb.Write(b[:n])
			if err != nil {
				break
			}
		}
		found <- sb.String()
	}()
	select {
	case s := <-found:
		if !strings.Contains(s, want) {
			t.Fatalf("output %q does not contain %q", s, want)
		}
		return s
	case <-time.After(10 * time.Second):
		t.Fatalf("no %q in output", want)
		return ""
	}
}

// A script that prompts through /dev/tty, as sudo does.
func TestSshExecPtyPassword(t *testing.T) {
	script := filepath.Join(t.TempDir(), "prompt.sh")
	err := os.WriteFile(script, []byte(`#!/bin/bash
stty -echo </dev/tty; printf 'PW: ' >/dev/tty; read -r p </dev/tty; stty echo </dev/tty
[ "$p" = test-secret ] && echo accepted
`), 0700)
	if err != nil {
		t.Fatal(err)
	}
	session := sshExecTestSession(t, "/bin/bash", true)
	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()
	if err := session.Start("echo data | " + script + "; exit 7"); err != nil {
		t.Fatal(err)
	}
	sshExecTestExpect(t, stdout, "PW: ")
	io.WriteString(stdin, "test-secret\r")
	if s := sshExecTestExpect(t, stdout, "accepted"); strings.Contains(s, "test-secret") {
		t.Errorf("password echoed: %q", s)
	}
	if code := sshExecTestWait(t, session); code != 7 {
		t.Errorf("exit status %d, want 7", code)
	}
}

func TestSshExecPtyInterrupt(t *testing.T) {
	session := sshExecTestSession(t, "/bin/bash", true)
	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()
	if err := session.Start("trap 'exit 9' INT; echo ready; while :; do sleep 0.1; done"); err != nil {
		t.Fatal(err)
	}
	sshExecTestExpect(t, stdout, "ready")
	io.WriteString(stdin, "\x03")
	go io.Copy(io.Discard, stdout)
	if code := sshExecTestWait(t, session); code != 9 {
		t.Errorf("exit status %d, want 9", code)
	}
}

// The session stdin is at EOF from the start in these cases.
func TestSshExecPtyExit(t *testing.T) {
	var seq strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&seq, "%d\r\n", i+1)
	}
	for _, c := range []struct {
		name, shell, command, want string
		code, count                int
	}{
		{"short", "/bin/bash", "test -t 0 -a -t 1 -a -t 2 && exit 7", "", 7, 50},
		{"output", "/bin/bash", "seq 3000; exit 5", seq.String(), 5, 20},
		{"late output", "/bin/bash", "sleep 0.5; echo late", "late\r\n", 0, 1},
		{"closed stdio", "/bin/bash", "exec <&- >&- 2>&-; sleep 0.5; exit 5", "", 5, 1},
		{"background job", "/bin/bash", "trap '' HUP; sleep 20 & exit 7", "", 7, 1},
		{"missing shell", "/nonexistent/shell", "true", "", 127, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for range c.count {
				session := sshExecTestSession(t, c.shell, true)
				var stdout bytes.Buffer
				session.Stdout = &stdout
				if err := session.Start(c.command); err != nil {
					t.Fatal(err)
				}
				if code := sshExecTestWait(t, session); code != c.code {
					t.Fatalf("exit status %d, want %d", code, c.code)
				}
				// The macOS terminal itself sometimes doubles a CR in bulk output.
				got := strings.ReplaceAll(stdout.String(), "\r\r\n", "\r\n")
				if c.code != 127 && got != c.want {
					t.Fatalf("got %d bytes of output, want %d", len(got), len(c.want))
				}
			}
		})
	}
}

func TestSshExecPtyResize(t *testing.T) {
	session := sshExecTestSession(t, "/bin/bash", true)
	stdout, _ := session.StdoutPipe()
	if err := session.Start("until [ \"$(stty size)\" = '41 133' ]; do sleep 0.05; done; echo resized"); err != nil {
		t.Fatal(err)
	}
	// Sent right away, it may arrive while the command is still starting.
	if err := session.WindowChange(41, 133); err != nil {
		t.Fatal(err)
	}
	sshExecTestExpect(t, stdout, "resized")
}

func TestSshExecPtyDisconnect(t *testing.T) {
	session := sshExecTestSession(t, "/bin/bash", true)
	stdout, _ := session.StdoutPipe()
	if err := session.Start("echo pid=$$.; exec sleep 60"); err != nil {
		t.Fatal(err)
	}
	s := sshExecTestExpect(t, stdout, ".")
	_, s, _ = strings.Cut(s, "pid=")
	s, _, _ = strings.Cut(s, ".")
	pid, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	for range 100 {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	syscall.Kill(pid, syscall.SIGKILL)
	t.Error("command survives the disconnect")
}

func TestSshExecWithoutPty(t *testing.T) {
	session := sshExecTestSession(t, "/bin/bash", false)
	var stdout, stderr bytes.Buffer
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader("a\nb"), &stdout, &stderr
	if err := session.Start("test -t 0 || cat; echo err >&2; exit 3"); err != nil {
		t.Fatal(err)
	}
	if code := sshExecTestWait(t, session); code != 3 {
		t.Errorf("exit status %d, want 3", code)
	}
	if stdout.String() != "a\nb" || stderr.String() != "err\n" {
		t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}
