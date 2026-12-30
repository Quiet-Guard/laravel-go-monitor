// Package quietguard reports the errors, logs, heartbeats, and modules of a
// Laravel application for Go to Quiet Guard. List it in bootstrap/app.go:
//
//	Packages: []laravel.Package{quietguard.New()},
//
// and set MONITOR_KEY. Nothing it does stops, slows, or fails the application:
// a setting that can't be read takes its default, and an unreachable server
// costs the reports, never a request.
package quietguard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"
)

const defaultURL = "https://quietguard.dev"

// Monitor is the package. Install it with laravel.Options.Packages.
type Monitor struct{ r *reporter }

// New returns the package, which reads its settings from the environment.
func New() *Monitor { return &Monitor{} }

// Register installs the package. It never returns an error: a monitoring
// setting is no reason for an application not to start.
func (m *Monitor) Register(app *laravel.Registrar) error {
	defer func() { _ = recover() }()

	r := newReporter(readSettings(app.Env(), app.Config()))
	r.readBuild(app.Config().App.BasePath)
	m.r = r

	app.Services(m)
	app.Commands(&testCommand{r}, &dependenciesCommand{r})
	if !r.active() {
		return nil
	}

	// The handler is installed even when logs aren't sent: the framework's own
	// line about an error is the only place that says where it happened.
	app.LogHandler(func(next slog.Handler) slog.Handler {
		r.next = next

		return &handler{r: r, next: next}
	})
	app.Errors(web.Errors{Report: r.report})
	app.Ticks(laravel.Tick{
		// Reports leave a moment after they are captured. The tick says that
		// the process lasts, and sends what is left when it stops.
		Name:          "monitor-flush",
		Every:         30 * time.Second,
		Immediately:   true,
		RunOnShutdown: true,
		Run: func(ctx context.Context) error {
			defer func() { _ = recover() }()
			r.hosted.Store(true)
			r.drain(ctx, shutdownWait)

			return nil
		},
	})

	return nil
}

// Heartbeat tells Quiet Guard that the task named slug has just run. Call it
// last in a scheduled task, so that it is only reached on success. It waits for
// the answer, at most MONITOR_TIMEOUT seconds, and does nothing when the
// package is off. The error is the caller's to ignore: returning it from the
// task marks the task as failed.
func Heartbeat(ctx context.Context, slug string) (err error) {
	defer func() {
		if recover() != nil {
			err = &Error{"the package isn't in laravel.Options.Packages"}
		}
	}()

	r := laravel.ServicesOf[*Monitor](ctx).r
	if !r.active() {
		return nil
	}
	if a := r.post(ctx, "/heartbeats/"+url.PathEscape(slug), nil); !a.ok() {
		return &Error{a.problem()}
	}

	return nil
}

// Error is a failure to reach Quiet Guard. The package never reports it.
type Error struct{ problem string }

func (e *Error) Error() string { return "monitor: " + e.problem }

func isOwn(err error) bool {
	_, own := errors.AsType[*Error](err)

	return own
}

type settings struct {
	url          string // "" when MONITOR_URL isn't an address
	bearer       func() string
	enabled      bool
	environment  string
	environments []string
	release      string
	timeout      time.Duration
	dedupe       time.Duration
	logs         bool
	logLevel     slog.Level
	private      []string // patterns of modules never sent
}

// readSettings reads each value with Lookup and parses it here: the typed
// methods of config.Env record a value they can't parse, which stops the
// application from starting.
func readSettings(env *config.Env, cfg *config.Config) settings {
	s := settings{
		url:          serverURL(env.String("MONITOR_URL", defaultURL)),
		enabled:      flag(env.String("MONITOR_ENABLED"), true),
		environment:  string(cfg.App.Env),
		environments: env.List("MONITOR_ENVIRONMENTS"),
		release:      env.String("MONITOR_RELEASE"),
		timeout:      time.Duration(number(env.String("MONITOR_TIMEOUT"), 1, 10, 3)) * time.Second,
		dedupe:       time.Duration(number(env.String("MONITOR_DEDUPE_SECONDS"), 0, 86400, 60)) * time.Second,
		logs:         flag(env.String("MONITOR_LOGS_ENABLED"), false),
		logLevel:     slog.LevelWarn,
	}
	// The address of a repository is a likely mistake, and it would match nothing.
	for _, pattern := range append(env.List("MONITOR_PRIVATE_MODULES"), env.List("GOPRIVATE")...) {
		pattern = strings.TrimPrefix(strings.TrimPrefix(pattern, "https://"), "http://")
		if pattern = strings.Trim(pattern, "/"); pattern == "" {
			continue
		}
		s.private = append(s.private, pattern)
		// The path of a module may end in .git too, so the pattern counts both ways.
		if short, found := strings.CutSuffix(pattern, ".git"); found {
			s.private = append(s.private, short)
		}
	}
	if len(s.environments) == 0 {
		s.environments = []string{"production", "staging"}
	}
	// In a closure, the key has no field that a %+v would print.
	if key := env.String("MONITOR_KEY"); key != "" {
		s.bearer = func() string { return "Bearer " + key }
	}
	switch strings.ToLower(env.String("MONITOR_LOG_LEVEL")) {
	case "debug":
		s.logLevel = slog.LevelDebug
	case "info", "notice":
		s.logLevel = slog.LevelInfo
	case "error", "critical", "alert", "emergency":
		s.logLevel = slog.LevelError
	}

	return s
}

var apiSuffix = regexp.MustCompile(`(?i)/api(/v\d+)?$`)

// serverURL returns the server's address without its path to the API, or ""
// for a value that isn't one. The hosted service isn't the fallback of a
// mistyped address: the reports of a self-hosted server aren't meant for it.
func serverURL(value string) string {
	value = apiSuffix.ReplaceAllString(strings.TrimRight(value, "/"), "")
	if u, err := url.Parse(value); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}

	return value
}

func flag(value string, otherwise bool) bool {
	switch strings.ToLower(value) {
	case "true", "(true)", "1", "on", "yes":
		return true
	case "false", "(false)", "0", "off", "no":
		return false
	}

	return otherwise
}

func number(value string, least, most, otherwise int) int {
	if n, err := strconv.Atoi(value); err == nil && n >= least && n <= most {
		return n
	}

	return otherwise
}

func (s settings) listed() bool { return slices.Contains(s.environments, s.environment) }

func (s settings) active() bool {
	return s.enabled && s.bearer != nil && s.url != "" && s.listed()
}

// readBuild learns what turns the compiler's file names, absolute on the
// machine that built the binary, into the application's own paths.
func (r *reporter) readBuild(basePath string) {
	if info, ok := debug.ReadBuildInfo(); ok {
		r.module, r.mainPackage = info.Main.Path, info.Path
	}

	var roots []string
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for more := true; more; {
		var f runtime.Frame
		if f, more = frames.Next(); f.Function == "main.main" {
			dir := filepath.ToSlash(filepath.Dir(f.File))
			roots = append(roots, strings.TrimSuffix(dir, strings.TrimPrefix(r.mainPackage, r.module)))
		}
	}
	if base, err := filepath.Abs(basePath); err == nil {
		roots = append(roots, filepath.ToSlash(base))
	}

	var hidden []string
	for _, root := range roots {
		if len(root) < 2 {
			continue
		}
		r.roots = append(r.roots, root+"/")
		if filepath.IsAbs(root) {
			hidden = append(hidden, root+"/", "")
		}
	}
	if home, err := os.UserHomeDir(); err == nil && len(home) > 1 {
		hidden = append(hidden, home+"/", "~/")
	}
	r.hidePaths = strings.NewReplacer(hidden...)
}

func (a answer) problem() string {
	switch {
	case a.err != nil:
		return fmt.Sprintf("Quiet Guard can't be reached: %v", a.err)
	case a.status == 401:
		return "MONITOR_KEY was refused (401)"
	}

	return strings.TrimSpace(fmt.Sprintf("Quiet Guard answered %d. %s", a.status, a.message()))
}
