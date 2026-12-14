package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/phuslu/log"
)

// FileWriter creates a timestamped file on first write. A restart should
// only consume a backup when the current file is full or the day has changed.
func resumeLogFile(w *log.FileWriter, enabled bool) (log.Writer, func() error) {
	if !enabled {
		return w, w.Rotate
	}
	name, err := os.Readlink(w.Filename)
	if err != nil || filepath.Base(name) != name {
		return w, w.Rotate
	}
	base := filepath.Base(w.Filename)
	prefix := strings.TrimSuffix(base, ".log") + "."
	now := time.Now()
	if !w.LocalTime {
		now = now.UTC()
	}
	clock, ok := strings.CutPrefix(name, prefix+now.Format(time.DateOnly)+"T")
	if !ok || len(clock) != len("15-04-05.log") {
		return w, w.Rotate
	}
	if _, err := time.Parse("15-04-05.log", clock); err != nil {
		return w, w.Rotate
	}

	path := filepath.Join(filepath.Dir(w.Filename), name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || w.MaxSize > 0 && info.Size() >= w.MaxSize {
		return w, w.Rotate
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return w, w.Rotate
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) {
		f.Close()
		return w, w.Rotate
	}
	r := &resumedLogFile{next: w, file: f, size: st.Size()}
	return log.IOWriteCloser{WriteCloser: r}, r.Rotate
}

type resumedLogFile struct {
	mu   sync.Mutex
	next *log.FileWriter
	file *os.File
	size int64
}

func (r *resumedLogFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return r.next.Write(p)
	}
	n, err := r.file.Write(p)
	r.size += int64(n)
	if err == nil && r.next.MaxSize > 0 && r.size > r.next.MaxSize {
		err = r.rotate()
	}
	return n, err
}

func (r *resumedLogFile) rotate() error {
	if err := r.next.Rotate(); err != nil {
		return err
	}
	if r.file != nil {
		r.file.Close()
		r.file = nil
	}
	return nil
}

func (r *resumedLogFile) Rotate() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotate()
}

func (r *resumedLogFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file != nil {
		return r.file.Close()
	}
	return r.next.Close()
}
