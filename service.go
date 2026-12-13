package main

// Helpers for running the bot unattended under a scheduler or service manager:
// working-directory fix-up, log file, single-instance lock, startup retries
// and panic recovery.

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"
)

const maxLogSize = 10 << 20 // rotate the log file at 10 MB

// useExecutableDir switches to the folder that holds the binary when the
// current folder has no .env. Schedulers often start programs in another
// folder (Task Scheduler uses C:\Windows\System32), which would otherwise
// lose .env and data/.
func useExecutableDir() {
	if _, err := os.Stat(".env"); err == nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dir := filepath.Dir(exe)
	if _, err := os.Stat(filepath.Join(dir, ".env")); err == nil {
		if err := os.Chdir(dir); err == nil {
			log.Printf("using %s as working folder", dir)
		}
	}
}

// setupLogging sends log output to both the console and path (when not
// empty), rotating the file to path+".1" once it passes maxLogSize.
func setupLogging(path string) {
	if path == "" || strings.EqualFold(path, "off") {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLogSize {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Printf("log file %s: %v (logging to console only)", path, err)
		return
	}
	log.SetOutput(io.MultiWriter(os.Stderr, f))
}

// acquireInstanceLock makes sure only one copy of the bot runs on this
// machine, by holding a localhost TCP port for the life of the process. The OS
// releases the port when the process exits, even after a crash, so there is
// no stale lock file to clean up. Returns an error if another copy holds it.
func acquireInstanceLock(port string) (net.Listener, error) {
	if port == "" || port == "0" || strings.EqualFold(port, "off") {
		return nil, nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		return nil, fmt.Errorf("another copy of cvebot is already running on this machine (port %s is in use); stop it first, or set LOCK_PORT to run a second bot", port)
	}
	return l, nil
}

// waitForTelegram checks the bot token, retrying while the network is not up
// yet (common right after boot). It gives up at once on a wrong token.
func waitForTelegram(ctx context.Context, tg *Telegram) (string, error) {
	delay := 5 * time.Second
	for {
		name, err := tg.Me(ctx)
		if err == nil {
			return name, nil
		}
		if strings.Contains(err.Error(), "Unauthorized") || strings.Contains(err.Error(), "Not Found") {
			return "", fmt.Errorf("TELEGRAM_BOT_TOKEN was rejected by Telegram: %w", err)
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		log.Printf("cannot reach Telegram yet (%v), retrying in %s", err, delay)
		backoff(ctx, delay)
		if delay < 2*time.Minute {
			delay *= 2
		}
	}
}

// safely runs fn and turns a panic into a logged error, so one bad record
// cannot take the whole bot down.
func safely(what string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s: panic: %v\n%s", what, r, debug.Stack())
		}
	}()
	return fn()
}

// isConflict reports Telegram's 409: another program is reading this bot's
// updates (a second copy elsewhere, or a webhook).
func isConflict(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Conflict")
}
