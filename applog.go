package main

// Per-run file logging for the desktop app: every goncrunner event plus app
// lifecycle lines go to gonc-gui-<timestamp>.log under the config dir so a
// tunnel session can be diagnosed after the fact (dev workflow: build, run,
// read the newest log). Old logs are pruned to keep the directory small.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gonc-gui/internal/goncrunner"
)

const runLogKeep = 5

type runLogger struct {
	mu sync.Mutex
	f  *os.File
}

var appRunLog runLogger

func runLogDir() string {
	dir, err := appConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "logs")
}

func startRunLog() {
	dir := runLogDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	pruneRunLogs(dir)
	f, err := os.Create(filepath.Join(dir, "gonc-gui-"+time.Now().Format("20060102-150405")+".log"))
	if err != nil {
		return
	}
	appRunLog.mu.Lock()
	appRunLog.f = f
	appRunLog.mu.Unlock()
	appRunLog.logf("app start pid=%d exe=%s", os.Getpid(), os.Args[0])
}

func stopRunLog() {
	appRunLog.mu.Lock()
	defer appRunLog.mu.Unlock()
	if appRunLog.f != nil {
		_ = appRunLog.f.Close()
		appRunLog.f = nil
	}
}

func pruneRunLogs(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var logs []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "gonc-gui-") && strings.HasSuffix(name, ".log") {
			logs = append(logs, filepath.Join(dir, name))
		}
	}
	if len(logs) < runLogKeep {
		return
	}
	sort.Strings(logs) // timestamped names sort chronologically
	for _, path := range logs[:len(logs)-runLogKeep+1] {
		_ = os.Remove(path)
	}
}

func (l *runLogger) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}
	fmt.Fprintf(l.f, "[%s] %s\n", time.Now().Format("01-02 15:04:05.000"), fmt.Sprintf(format, args...))
}

// logEvent records one runner event. Events without a message (empty
// vpn_details pushes) are skipped; traffic snapshots collapse to one line.
func (l *runLogger) logEvent(mode string, e goncrunner.Event) {
	switch {
	case e.Type == "traffic":
		l.logf("[%s] traffic in=%d out=%d inBps=%.0f outBps=%.0f elapsed=%s",
			mode, e.InBytes, e.OutBytes, e.InBps, e.OutBps, e.Elapsed)
		return
	case strings.TrimSpace(e.Message) == "":
		return
	}
	line := fmt.Sprintf("[%s] %s/%s %s", mode, e.Type, strings.ToUpper(e.Level), e.Message)
	if e.LocalURL != "" {
		line += " url=" + e.LocalURL
	}
	l.logf("%s", line)
}
