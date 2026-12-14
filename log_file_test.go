package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phuslu/log"
)

func TestResumeLogFile(t *testing.T) {
	for _, mode := range []string{"restart", "size", "midnight", "yesterday", "full", "cli", "other profile"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			w := &log.FileWriter{Filename: filepath.Join(dir, "local.log"), MaxSize: 1024}
			day := time.Now().UTC()
			if mode == "yesterday" {
				day = day.AddDate(0, 0, -1)
			}
			name := "local." + day.Format(time.DateOnly) + "T00-00-00.log"
			if day.Hour() == 0 {
				name = "local." + day.Format(time.DateOnly) + "T23-00-00.log"
			}
			if mode == "other profile" {
				name = "other." + name
			}
			path := filepath.Join(dir, name)
			before := "previous run\n"
			if mode == "size" {
				before = strings.Repeat("x", int(w.MaxSize)-1)
			}
			if mode == "full" {
				before = strings.Repeat("x", int(w.MaxSize))
			}
			if err := os.WriteFile(path, []byte(before), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(name, w.Filename); err != nil {
				t.Fatal(err)
			}
			writer, rotate := resumeLogFile(w, mode != "cli")
			if mode == "yesterday" || mode == "full" || mode == "cli" || mode == "other profile" {
				if writer != w {
					t.Fatal("unexpected append")
				}
				return
			}
			logger := log.Logger{Writer: writer}
			logger.Info().Msg("first")
			if mode == "midnight" {
				if err := rotate(); err != nil {
					t.Fatal(err)
				}
			}
			logger.Info().Msg("second")
			if err := writer.(io.Closer).Close(); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(path)
			if err != nil || !strings.HasPrefix(string(b), before) || !strings.Contains(string(b), "first") || strings.Contains(string(b), "second") != (mode == "restart") {
				t.Fatalf("unexpected resumed log contents: %q, %v", b, err)
			}
			if mode != "restart" {
				for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
					target, err := os.Readlink(w.Filename)
					if err == nil && target != name {
						break
					}
					time.Sleep(time.Millisecond)
				}
				b, err = os.ReadFile(w.Filename)
				if err != nil || !strings.Contains(string(b), "second") {
					t.Fatalf("unexpected rotated log contents: %q, %v", b, err)
				}
			}
		})
	}
}
