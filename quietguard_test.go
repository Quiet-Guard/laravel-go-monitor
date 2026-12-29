package quietguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/queue"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"
	"go.laravel.com/web"
)

var testKey = "lm_" + strings.Repeat("k3Y9", 10)

// server stands for Quiet Guard: it keeps what it receives.
type server struct {
	*httptest.Server
	mu       sync.Mutex
	requests []received
}

type received struct {
	path, bearer, raw string
	report            struct {
		Exception exception
		Context   map[string]any
		Skipped   int
	}
	logs []logLine
}

func newServer(t *testing.T, answer http.HandlerFunc) *server {
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got := received{path: r.URL.EscapedPath(), bearer: r.Header.Get("Authorization"), raw: string(raw)}
		_ = json.Unmarshal(raw, &got.report)
		var batch struct{ Logs []logLine }
		_ = json.Unmarshal(raw, &batch)
		got.logs = batch.Logs
		s.mu.Lock()
		s.requests = append(s.requests, got)
		s.mu.Unlock()
		if answer != nil {
			answer(w, r)

			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"message":"accepted","stored":true}`)
	}))
	t.Cleanup(s.Close)

	return s
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func (s *server) to(path string) (found []received) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.path == "/api/v1"+path {
			found = append(found, r)
		}
	}

	return found
}

// wait returns the requests to path once there are count of them.
func (s *server) wait(t *testing.T, path string, count int) []received {
	t.Helper()
	for range 400 {
		if found := s.to(path); len(found) >= count {
			return found
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d requests to %s, want %d", len(s.to(path)), path, count)

	return nil
}

func here() int64 {
	_, _, line, _ := runtime.Caller(1)

	return int64(line)
}

type declined struct{}

func (*declined) Error() string { return "card declined for jean@example.fr" }

type command struct {
	name string
	run  func(ctx context.Context) error
}

func (c command) Name() string                                      { return c.name }
func (command) Description() string                                 { return "A command of the test." }
func (c command) Run(ctx context.Context, _ *console.Console) error { return c.run(ctx) }

type failingJob struct{}

var attempts atomic.Int64

func (failingJob) JobOptions() queue.Options { return queue.Options{Tries: 3} }

func (failingJob) Handle(context.Context) error {
	attempts.Add(1)

	return errors.New("the job failed")
}

var lines struct{ returned, panicked, reported atomic.Int64 }

func options(m *Monitor) laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{m},
		Jobs:     []any{failingJob{}},
		Commands: []laravel.Command{
			command{"demo:fail", func(context.Context) error { return errors.New("the command failed") }},
			command{"demo:job", func(ctx context.Context) error {
				_, err := queue.Dispatch(ctx, failingJob{})

				return err
			}},
			command{"demo:many", func(ctx context.Context) error {
				for i := range 60 {
					laravel.Report(ctx, fmt.Errorf("failure: %w", manyErrors[i%len(manyErrors)]))
					slog.WarnContext(ctx, "many")
				}

				return errors.New("and the last one")
			}},
			command{"demo:log", func(ctx context.Context) error {
				slog.WarnContext(ctx, "a warning")

				return nil
			}},
		},
		Schedule: func(_ context.Context, s *schedule.Schedule) {
			s.Call("nightly", func(context.Context) error { return errors.New("the task failed") }).EveryMinute()
		},
		Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
			route.Post("/orders/{order}", func(r *web.Request) *web.Response {
				lines.returned.Store(here() + 1)
				return web.Fail(fmt.Errorf("storing: %w", &declined{}))
			})
			route.Get("/panic", func(r *web.Request) *web.Response {
				var none []int
				lines.panicked.Store(here() + 1)
				return web.Text(fmt.Sprint(none[3]))
			})
			route.Get("/wrapped", func(r *web.Request) *web.Response {
				return web.Fail(web.Errorf(http.StatusBadGateway, "provider: %w", &fs.PathError{Op: "open", Path: "x", Err: fs.ErrNotExist}))
			})
			route.Get("/reported", func(r *web.Request) *web.Response {
				lines.reported.Store(here() + 1)
				r.Report(errors.New("carried on"))

				return web.Text("ok")
			})
			route.Get("/missing", func(r *web.Request) *web.Response { return web.Abort(http.StatusNotFound) })
		}},
	}
}

type (
	errA struct{ error }
	errB struct{ error }
	errC struct{ error }
)

var manyErrors = []error{errA{errors.New("a")}, errB{errors.New("b")}, errC{errors.New("c")}}

func environment(s *server, more ...string) laraveltest.Option {
	vars := map[string]string{
		"MONITOR_URL": s.URL, "MONITOR_KEY": testKey, "MONITOR_ENVIRONMENTS": "testing", "MONITOR_RELEASE": "abc123",
	}
	for i := 0; i < len(more); i += 2 {
		vars[more[i]] = more[i+1]
	}

	return laraveltest.Env(vars)
}

// app is an application under test, with the logger that its code would use.
type app struct {
	*laraveltest.Client
	logger *slog.Logger
}

func newApp(t *testing.T, s *server, more ...string) (app, *reporter) {
	t.Helper()
	m := New()
	client := start(t, options(m), environment(s, more...))

	return client, m.r
}

func start(t *testing.T, o laravel.Options, with ...laraveltest.Option) (a app) {
	t.Helper()
	o.LogHandler = func(next slog.Handler, _ *config.Env) (slog.Handler, error) {
		a.logger = slog.New(next)

		return next, nil
	}
	a.Client = laraveltest.New(t, o, with...)

	return a
}

func TestAReturnedErrorIsReportedFromWhereItFailed(t *testing.T) {
	s := newServer(t, nil)
	client, _ := newApp(t, s)
	client.WithHeader("User-Agent", "Secret-Agent").WithHeader("X-Private", "header-value").WithIP("203.0.113.9").
		PostJSON("/api/orders/order-4242?coupon=query-value", map[string]any{"field": "body-value"}).AssertStatus(500)

	got := s.wait(t, "/ingest", 1)[0]
	e, c := got.report.Exception, got.report.Context
	if e.Class != "*quietguard.declined" || e.Message != "storing: card declined for [redacted:email]" {
		t.Errorf("got %q %q", e.Class, e.Message)
	}
	if e.File != "/app/quietguard_test.go" || int64(e.Line) != lines.returned.Load() {
		t.Errorf("at %s:%d, want line %d", e.File, e.Line, lines.returned.Load())
	}
	if c["method"] != "POST" || c["route"] != "/api/orders/{order}" || c["environment"] != "testing" || c["release"] != "abc123" {
		t.Errorf("context %v", c)
	}
	if _, err := time.Parse(time.RFC3339, c["occurred_at"].(string)); err != nil {
		t.Error(err)
	}
	if got.bearer != "Bearer "+testKey {
		t.Error("the key isn't sent as a bearer")
	}
	for _, private := range []string{"order-4242", "query-value", "header-value", "body-value", "Secret-Agent", "203.0.113.9", testKey} {
		if strings.Contains(got.raw, private) {
			t.Errorf("%s left the application: %s", private, got.raw)
		}
	}
}

func TestAPanicIsReportedWithItsTrace(t *testing.T) {
	s := newServer(t, nil)
	client, _ := newApp(t, s)
	client.Get("/api/panic").AssertStatus(500)

	got := s.wait(t, "/ingest", 1)[0]
	e := got.report.Exception
	if e.Class != "runtime.boundsError" || !strings.Contains(e.Message, "index out of range [3]") {
		t.Errorf("got %q %q", e.Class, e.Message)
	}
	if e.File != "/app/quietguard_test.go" || int64(e.Line) != lines.panicked.Load() {
		t.Errorf("at %s:%d, want line %d", e.File, e.Line, lines.panicked.Load())
	}
	if len(e.Trace) < 5 || len(e.Trace) > maxFrames || e.Trace[0].Line != e.Line || !strings.HasPrefix(e.Trace[0].Function, "laravel-go-monitor.options.") {
		t.Fatalf("trace %+v", e.Trace)
	}
	framework := false
	for _, f := range e.Trace {
		framework = framework || strings.HasPrefix(f.File, "/vendor/go.laravel.com/web/")
		if !strings.HasPrefix(f.File, "/app/") && !strings.HasPrefix(f.File, "/vendor/") {
			t.Errorf("frame %+v", f)
		}
	}
	if !framework {
		t.Error("the framework's frames are missing")
	}
	assertNothingOfThisMachine(t, got.raw)
}

func assertNothingOfThisMachine(t *testing.T, raw string) {
	t.Helper()
	home, _ := os.UserHomeDir()
	directory, _ := os.Getwd()
	for _, private := range []string{home, directory, runtime.GOROOT()} {
		if private != "" && strings.Contains(raw, private) {
			t.Errorf("%s left the machine: %s", private, raw)
		}
	}
}

func TestWrappersGiveWayToTheirCause(t *testing.T) {
	s := newServer(t, nil)
	client, _ := newApp(t, s)
	client.Get("/api/wrapped").AssertStatus(http.StatusBadGateway)
	if got := s.wait(t, "/ingest", 1)[0].report.Exception.Class; got != "*fs.PathError" {
		t.Errorf("got %q", got)
	}

	for want, err := range map[string]error{
		"*web.PanicError":      &web.PanicError{Value: "text"},
		"*quietguard.declined": &queue.PanicError{Value: &declined{}},
		"*errors.errorString":  &schedule.PanicError{Value: fmt.Errorf("a: %w", errors.New("b"))},
		"*web.Error":           &web.Error{Status: 500},
	} {
		if got := className(err); got != want {
			t.Errorf("className = %q, want %q", got, want)
		}
	}
}

func TestAReportedErrorSaysWhereItWasReported(t *testing.T) {
	s := newServer(t, nil)
	client, _ := newApp(t, s)
	client.Get("/api/reported").AssertOK()
	if e := s.wait(t, "/ingest", 1)[0].report.Exception; e.File != "/app/quietguard_test.go" || int64(e.Line) != lines.reported.Load() {
		t.Errorf("at %s:%d, want line %d", e.File, e.Line, lines.reported.Load())
	}
}

func TestClientErrorsAreNotReported(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s)
	client.Get("/api/missing").AssertStatus(404)
	r.drain(context.Background(), time.Second)
	if n := len(s.to("/ingest")); n != 0 {
		t.Errorf("%d reports", n)
	}
}

func TestALoggerThatWritesNothingHidesNothing(t *testing.T) {
	s := newServer(t, nil)
	o := options(New())
	o.Logger = slog.New(slog.DiscardHandler)
	laraveltest.New(t, o, environment(s, "LOG_LEVEL", "error")).Get("/api/panic").AssertStatus(500)
	if e := s.wait(t, "/ingest", 1)[0].report.Exception; int64(e.Line) != lines.panicked.Load() || len(e.Trace) == 0 {
		t.Errorf("got %+v", e)
	}
}

func TestAnErrorWithoutItsLogLineIsFiledUnderItsRoute(t *testing.T) {
	s := newServer(t, nil)
	o := options(New())
	o.LogHandler = func(slog.Handler, *config.Env) (slog.Handler, error) { return slog.DiscardHandler, nil }
	laraveltest.New(t, o, environment(s)).Post("/api/orders/1", nil).AssertStatus(500)
	if e := s.wait(t, "/ingest", 1)[0].report.Exception; e.File != "/app/route |api|orders|{order}" || e.Line != 0 {
		t.Errorf("at %s:%d", e.File, e.Line)
	}
}

func TestACommandSendsBeforeItReturns(t *testing.T) {
	for name, want := range map[string]string{"demo:fail": "the command failed", "schedule:run": "the task failed"} {
		s := newServer(t, nil)
		client, _ := newApp(t, s)
		client.Command(name)
		got := s.to("/ingest") // without waiting
		if len(got) == 0 {
			t.Errorf("%s returned before its error was sent", name)

			continue
		}
		e, c := got[0].report.Exception, got[0].report.Context
		if e.Message != want || e.Class != "*errors.errorString" || e.File != "/app/quietguard_test.go" || c["command"] != name {
			t.Errorf("%s sent %+v %v", name, e, c)
		}
		if name == "schedule:run" && c["task"] != "nightly" {
			t.Errorf("%s has the context %v", name, c)
		}
	}
}

func TestARetriedJobReportsItsFinalFailureOnly(t *testing.T) {
	attempts.Store(0)
	s := newServer(t, nil)
	m := New()
	o := options(m)
	o.Drivers = []db.Driver{sqlite.Driver}
	o.Migrations = []db.Migration{{Name: "0001_create_jobs_table", Run: queue.CreateTables}}
	client := start(t, o, environment(s, "DATABASE_URL", "sqlite:"+t.TempDir()+"/db.sqlite", "MONITOR_DEDUPE_SECONDS", "0"), laraveltest.Queue("database"))
	client.Command("migrate --force").AssertSuccessful()
	client.Command("demo:job").AssertSuccessful()
	client.Command("queue:work --stop-when-empty").AssertSuccessful()
	m.r.drain(context.Background(), time.Second)

	got := s.to("/ingest")
	if attempts.Load() != 3 || len(got) != 1 {
		t.Fatalf("%d attempts and %d reports, want 3 and 1", attempts.Load(), len(got))
	}
	if e, c := got[0].report.Exception, got[0].report.Context; e.File != "/app/quietguard_test.go" || !strings.HasSuffix(fmt.Sprint(c["job"]), "failingJob") {
		t.Errorf("sent %+v %v", e, c)
	}
}

func TestACommandSendsItsLogsBeforeItReturns(t *testing.T) {
	s := newServer(t, nil)
	client, _ := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	useAsDefault(t, client)
	client.Command("demo:log")
	if got := s.to("/logs"); len(got) != 1 || got[0].logs[0].Message != "a warning" || got[0].logs[0].Context["command"] != "demo:log" {
		t.Errorf("got %+v", got)
	}
}

// useAsDefault makes slog's functions log with the application, as Run does.
func useAsDefault(t *testing.T, client app) {
	before := slog.Default()
	slog.SetDefault(client.logger)
	t.Cleanup(func() { slog.SetDefault(before) })
}

func TestACommandWaitsForADeadServerOnce(t *testing.T) {
	hang := make(chan struct{})
	s := newServer(t, func(http.ResponseWriter, *http.Request) { <-hang })
	defer close(hang)
	client, _ := newApp(t, s, "MONITOR_DEDUPE_SECONDS", "0", "MONITOR_LOGS_ENABLED", "1", "MONITOR_TIMEOUT", "10")
	useAsDefault(t, client)
	started := time.Now()
	client.Command("demo:many")
	client.Command("demo:fail")
	if took := time.Since(started); took < 2*time.Second || took > 3500*time.Millisecond {
		t.Errorf("61 errors and a dead server took %s", took)
	}
}

func TestARequestNeverWaits(t *testing.T) {
	hang := make(chan struct{})
	s := newServer(t, func(http.ResponseWriter, *http.Request) { <-hang })
	defer close(hang)
	client, _ := newApp(t, s, "MONITOR_DEDUPE_SECONDS", "0")
	client.Get("/api/panic")
	s.wait(t, "/ingest", 1) // the sender is stuck
	started := time.Now()
	for range 200 {
		client.Get("/api/panic")
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("200 failing requests took %s", took)
	}
}

func TestARepeatedErrorIsSentOnceWithItsCount(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_DEDUPE_SECONDS", "1")
	for range 5 {
		client.Get("/api/panic")
	}
	client.Get("/api/wrapped") // another place, another report
	r.drain(context.Background(), time.Second)
	if got := s.wait(t, "/ingest", 2); len(got) != 2 || got[0].report.Skipped != 0 {
		t.Fatalf("%d reports, skipped %d", len(got), got[0].report.Skipped)
	}
	time.Sleep(1100 * time.Millisecond)
	client.Get("/api/panic")
	if got := s.wait(t, "/ingest", 3)[2].report.Skipped; got != 4 {
		t.Errorf("skipped %d, want 4", got)
	}
}

func TestTheMemoryOfRepeatsIsBounded(t *testing.T) {
	r := newReporter(settings{dedupe: time.Hour})
	for i := range 5 * maxSeen {
		if _, send := r.admit(place{"c", "f", i}); !send {
			t.Fatal("a new place was held back")
		}
	}
	if len(r.seen) > maxSeen {
		t.Errorf("%d places kept", len(r.seen))
	}
}

func TestAFullQueueDropsAndCounts(t *testing.T) {
	s := newServer(t, nil)
	r := newReporter(settings{url: s.URL, bearer: func() string { return "" }, timeout: time.Second})
	r.hosted.Store(true)
	r.kicked.Store(true) // no sender yet
	var notices strings.Builder
	r.next = slog.NewTextHandler(&notices, nil)
	for range r.exceptions.limit + 7 {
		r.report(context.Background(), errors.New("again"))
	}
	if len(r.exceptions.queue) != r.exceptions.limit || r.dropped != 7 {
		t.Errorf("%d kept, %d dropped", len(r.exceptions.queue), r.dropped)
	}
	r.drain(context.Background(), 5*time.Second)
	if !strings.Contains(notices.String(), "7 reports were dropped") {
		t.Errorf("the operator reads %q", notices.String())
	}
}

func TestAnUnsentOccurrenceIsCountedInTheNextReport(t *testing.T) {
	r := newReporter(settings{dedupe: time.Hour, bearer: func() string { return "" }})
	r.hosted.Store(true)
	r.kicked.Store(true)
	r.exceptions.limit = 0
	r.report(context.Background(), errors.New("dropped"))
	r.report(context.Background(), errors.New("dropped"))
	r.exceptions.limit = 1
	r.report(context.Background(), errors.New("kept"))
	var kept report
	if err := json.Unmarshal(r.exceptions.queue[0], &kept); err != nil || kept.Skipped != 2 {
		t.Errorf("skipped %d, want 2 (%v)", kept.Skipped, err)
	}
}

func TestNothingIsKeptOrSentWhenThePackageIsOff(t *testing.T) {
	for _, vars := range [][]string{
		{"MONITOR_KEY", ""},
		{"MONITOR_ENABLED", "false"},
		{"MONITOR_ENVIRONMENTS", ""}, // production and staging
		{"MONITOR_ENVIRONMENTS", "production"},
		{"MONITOR_URL", "monitor.example.com"},
	} {
		s := newServer(t, nil)
		client, r := newApp(t, s, append(vars, "MONITOR_LOGS_ENABLED", "true")...)
		client.Get("/api/panic").AssertStatus(500)
		client.Command("demo:fail")
		if err := Heartbeat(client.Context(), "nightly"); err != nil {
			t.Errorf("%v: %v", vars, err)
		}
		r.drain(context.Background(), time.Second)
		if len(s.requests) != 0 || len(r.exceptions.queue)+len(r.logLines.queue)+len(r.pending) != 0 {
			t.Errorf("%v: something was sent or kept", vars)
		}
	}
}

func TestABadSettingTakesItsDefault(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_ENABLED", "maybe", "MONITOR_TIMEOUT", "-4", "MONITOR_DEDUPE_SECONDS", "soon",
		"MONITOR_LOGS_ENABLED", "perhaps", "MONITOR_LOG_LEVEL", "loud", "MONITOR_URL", s.URL+"/api/v1/")
	if r.timeout != 3*time.Second || r.dedupe != time.Minute || r.logs || r.logLevel != slog.LevelWarn || r.url != s.URL {
		t.Errorf("got %+v", r.settings)
	}
	client.Get("/api/panic")
	s.wait(t, "/ingest", 1)
}

func TestTheOperatorIsToldOnceAndNeverSeesTheKey(t *testing.T) {
	var out strings.Builder
	o := options(New())
	o.Logger = slog.New(slog.NewTextHandler(&out, nil))
	s := newServer(t, status(http.StatusUnauthorized))
	client := laraveltest.New(t, o, environment(s))
	r := o.Packages[0].(*Monitor).r
	client.Get("/api/panic")
	for range 3 { // three pauses, one line
		r.mu.Lock()
		r.exceptions.until = time.Time{}
		r.mu.Unlock()
		r.drain(context.Background(), time.Second)
	}
	fmt.Fprintf(&out, "%v %+v %#v %+v %v", r.settings, r.settings, r.settings, *o.Packages[0].(*Monitor), Heartbeat(client.Context(), "x"))
	if strings.Contains(out.String(), testKey) {
		t.Error("the key was printed")
	}
	if n := strings.Count(out.String(), "MONITOR_KEY was refused (401)."); n != 1 {
		t.Errorf("%d lines for the operator, want 1:\n%s", n, out.String())
	}
}

func TestARefusalPausesTheSending(t *testing.T) {
	for code, want := range map[int]time.Duration{401: refusedPause, 402: refusedPause, 403: refusedPause, 500: networkPause, 302: networkPause} {
		s := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(code)
		})
		client, r := newApp(t, s, "MONITOR_DEDUPE_SECONDS", "0")
		for range 3 {
			client.Get("/api/panic")
			r.drain(context.Background(), time.Second)
		}
		if n := len(s.requests); n != 1 {
			t.Errorf("%d: %d requests, want 1", code, n)
		}
		if left := time.Until(r.exceptions.until); left < want-5*time.Second || left > want {
			t.Errorf("%d: pauses for %s, want %s", code, left, want)
		}
		if n := len(r.exceptions.queue); n != 3 {
			t.Errorf("%d: %d reports kept for later, want 3", code, n)
		}
	}
}

func TestTooManyRequestsWaitsAsLongAsAsked(t *testing.T) {
	for header, want := range map[string]time.Duration{"7": 7 * time.Second, "99999": 5 * time.Minute, "-3": time.Second, "tomorrow": time.Minute, "": time.Minute} {
		s := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", header)
			w.WriteHeader(http.StatusTooManyRequests)
		})
		client, r := newApp(t, s)
		client.Get("/api/panic")
		r.drain(context.Background(), time.Second)
		r.mu.Lock()
		left := time.Until(r.exceptions.until)
		r.mu.Unlock()
		if left < want-3*time.Second || left > want {
			t.Errorf("Retry-After %q pauses for %s, want %s", header, left, want)
		}
	}
}

func TestAReportIsTriedThreeTimesAtMost(t *testing.T) {
	s := newServer(t, status(http.StatusInternalServerError))
	client, r := newApp(t, s)
	client.Get("/api/panic")
	for range 6 {
		r.mu.Lock()
		r.exceptions.until = time.Time{}
		r.mu.Unlock()
		r.drain(context.Background(), time.Second)
	}
	if n := len(s.requests); n != maxTries {
		t.Errorf("%d requests, want %d", n, maxTries)
	}
}

func TestAReportTheServerCannotReadIsNotKept(t *testing.T) {
	s := newServer(t, status(http.StatusUnprocessableEntity))
	client, r := newApp(t, s)
	client.Get("/api/panic")
	client.Get("/api/wrapped")
	r.drain(context.Background(), time.Second)
	if n := len(s.to("/ingest")); n != 2 || len(r.exceptions.queue) != 0 {
		t.Errorf("%d requests, %d kept", n, len(r.exceptions.queue))
	}
}

func TestRefusedLogsDoNotStopTheExceptions(t *testing.T) {
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/logs") {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusAccepted)
		}
	})
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	client.logger.Warn("one")
	r.drain(context.Background(), time.Second)
	client.logger.Warn("two")
	client.Get("/api/panic")
	r.drain(context.Background(), time.Second)
	if logs, reports := len(s.to("/logs")), len(s.to("/ingest")); logs != 1 || reports != 1 {
		t.Errorf("%d log requests and %d reports, want 1 and 1", logs, reports)
	}
}

func TestLogsLeaveInBatchesWithTheirSecretsMasked(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	r.kicked.Store(true) // send only when told to
	logger := client.logger
	logger.Info("below the level")
	home, _ := os.UserHomeDir()
	logger.With("api_key", "with-secret").WithGroup("customer").Warn("paid by jean@example.fr",
		"password", "attr-secret", "id", 7, "ratio", math.NaN(), "took", 2*time.Second, "error", errors.New("open "+home+"/x: sk_live_"+strings.Repeat("a1B2", 6)),
		slog.Group("card", "number", "4242 4242 4242 4242"), "address", struct {
			City  string `json:"city"`
			Token string `json:"token"`
		}{"Perpignan", "field-secret"})
	client.Get("/api/panic") // the framework's own line about it isn't a log
	for range 249 {
		logger.Error("again\xff")
	}
	r.drain(context.Background(), 5*time.Second)

	got := s.to("/logs")
	if len(got) != 3 || len(got[0].logs) != 100 || len(got[2].logs) != 50 {
		t.Fatalf("%d batches", len(got))
	}
	first := got[0].logs[0]
	if first.Level != "warning" || first.Message != "paid by [redacted:email]" || first.Environment != "testing" || first.Release != "abc123" || first.Channel != "github.com/Quiet-Guard/laravel-go-monitor" {
		t.Errorf("got %+v", first)
	}
	for key, want := range map[string]any{
		"api_key": scrubbed, "customer.password": scrubbed, "customer.id": 7.0, "customer.ratio": "NaN", "customer.took": "2s",
		"customer.error": "open ~/x: [redacted:stripe]", "customer.card.number": "[redacted:card]",
		"customer.address.city": "Perpignan", "customer.address.token": scrubbed,
	} {
		if first.Context[key] != want {
			t.Errorf("%s = %v, want %v", key, first.Context[key], want)
		}
	}
	for _, batch := range got {
		if strings.Contains(batch.raw, "-secret") || strings.Contains(batch.raw, "index out of range") {
			t.Error("a secret, or an error already reported, is in the logs")
		}
	}
	if got[0].logs[1].Message != "again\uFFFD" {
		t.Errorf("got %q", got[0].logs[1].Message)
	}
}

func TestLogsAreOffByDefaultAndFollowTheirLevel(t *testing.T) {
	for _, c := range []struct {
		vars []string
		want int
	}{{nil, 0}, {[]string{"MONITOR_LOGS_ENABLED", "true", "MONITOR_LOG_LEVEL", "error"}, 1}, {[]string{"MONITOR_LOGS_ENABLED", "true", "MONITOR_LOG_LEVEL", "debug"}, 3}} {
		s := newServer(t, nil)
		client, r := newApp(t, s, c.vars...)
		client.logger.Debug("d")
		client.logger.Warn("w")
		client.logger.Error("e")
		r.drain(context.Background(), time.Second)
		n := 0
		for _, batch := range s.to("/logs") {
			n += len(batch.logs)
		}
		if n != c.want {
			t.Errorf("%v: %d lines, want %d", c.vars, n, c.want)
		}
	}
}

func TestTheApplicationsLogIsLeftAsItWas(t *testing.T) {
	var with, without strings.Builder
	noTime := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}

		return a
	}}
	s := newServer(t, nil)
	for out, packages := range map[*strings.Builder][]laravel.Package{&with: {New()}, &without: nil} {
		o := options(nil)
		o.Packages, o.Logger = packages, slog.New(slog.NewTextHandler(out, noTime))
		logger := start(t, o, environment(s, "MONITOR_LOGS_ENABLED", "true", "MONITOR_LOG_LEVEL", "debug")).logger
		logger.Debug("hidden")
		logger.With("a", 1).WithGroup("g").Warn("shown", "b", 2)
	}
	if with.String() != without.String() || with.Len() == 0 {
		t.Errorf("with the package:\n%s\nwithout:\n%s", with.String(), without.String())
	}
}

type hostile struct{}

func (hostile) MarshalJSON() ([]byte, error) { panic("no") }

func TestAPanicInThePackageStaysInIt(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	client.logger.Warn("hostile", "value", hostile{})
	r.report(nil, errors.New("no context")) //nolint:staticcheck
	r.hidePaths = nil                       // breaks clean
	if got := r.clean("sk_live_"+strings.Repeat("a1B2", 6), 100); got != unscannable {
		t.Errorf("got %q", got)
	}
	client.Get("/api/panic").AssertStatus(500)
}

func TestHeartbeat(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s)
	if err := Heartbeat(client.Context(), "nightly/report"); err != nil {
		t.Error(err)
	}
	if n := len(s.to("/heartbeats/nightly%2Freport")); n != 1 {
		t.Errorf("%+v", s.requests)
	}
	if err := Heartbeat(context.Background(), "nightly"); err == nil {
		t.Error("no error without the package")
	}

	s.Close()
	err := Heartbeat(client.Context(), "nightly")
	if err == nil {
		t.Fatal("no error from a server that is gone")
	}
	laravel.Report(client.Context(), fmt.Errorf("the task failed: %w", err))
	if len(r.exceptions.queue) != 0 {
		t.Error("the package reported its own failure")
	}
}

func TestTheTestCommand(t *testing.T) {
	for _, c := range []struct {
		vars   []string
		answer http.HandlerFunc
		exit   int
		says   string
	}{
		{nil, nil, 0, "accepted"},
		{[]string{"MONITOR_ENVIRONMENTS", "production"}, nil, 0, "isn't in MONITOR_ENVIRONMENTS (production)"},
		{[]string{"MONITOR_KEY", ""}, nil, 1, "MONITOR_KEY is empty"},
		{[]string{"MONITOR_ENABLED", "off"}, nil, 1, "disabled"},
		{[]string{"MONITOR_URL", "nowhere"}, nil, 1, "MONITOR_URL"},
		{[]string{"MONITOR_URL", "http://127.0.0.1:1"}, nil, 1, "can't be reached"},
		{nil, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(202)
			_, _ = io.WriteString(w, `{"message":"accepted","stored":false}`)
		}, 1, "quota"},
		{nil, status(200), 1, "Check MONITOR_URL"},
		{nil, status(401), 1, "refused (401)"},
		{nil, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(402)
			_, _ = io.WriteString(w, `{"message":"Ingestion is suspended."}`)
		}, 1, "answered 402. Ingestion is suspended."},
		{nil, status(403), 1, "answered 403"},
	} {
		s := newServer(t, c.answer)
		client, _ := newApp(t, s, c.vars...)
		result := client.Command("monitor:test")
		result.AssertExitCode(c.exit)
		if output := strings.Join(strings.Fields(result.Stdout+result.Stderr), " "); !strings.Contains(output, c.says) || strings.Contains(output, testKey) {
			t.Errorf("%v says %q, want %q", c.vars, output, c.says)
		}
		if n := len(s.to("/ingest")); n > 1 {
			t.Errorf("%v sent %d reports", c.vars, n)
		}
	}
}

func TestTheTickSendsWhatIsLeft(t *testing.T) {
	s := newServer(t, status(500))
	client, r := newApp(t, s)
	client.Get("/api/panic")
	if err := client.Tick("monitor-flush"); err != nil {
		t.Error(err)
	}
	if n := len(s.to("/ingest")); n != 1 || !r.hosted.Load() {
		t.Errorf("%d requests", n)
	}
}

func TestRegisteringTwiceIsRegisteringOnce(t *testing.T) {
	s, m := newServer(t, nil), New()
	laraveltest.New(t, options(m), environment(s))
	client := laraveltest.New(t, options(m), environment(s))
	client.Get("/api/panic")
	m.r.drain(context.Background(), time.Second)
	if n := len(s.wait(t, "/ingest", 1)); n != 1 {
		t.Errorf("%d reports", n)
	}
}

func TestManyGoroutinesAtOnce(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_DEDUPE_SECONDS", "0", "MONITOR_LOGS_ENABLED", "true")
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() {
			client.NewBrowser().Get("/api/panic")
			client.logger.Warn("at once")
			r.drain(context.Background(), time.Second)
		})
	}
	all.Wait()
	r.drain(context.Background(), 5*time.Second)
	for _, got := range s.wait(t, "/ingest", 20) {
		if int64(got.report.Exception.Line) != lines.panicked.Load() {
			t.Errorf("at %s:%d", got.report.Exception.File, got.report.Exception.Line)
		}
	}
}

func TestFilesLoseTheMachineThatBuiltThem(t *testing.T) {
	r := &reporter{module: "app", mainPackage: "app/cmd/web", roots: []string{"/Users/jean/shop/", "app/"}}
	for location, want := range map[string]string{
		"/Users/jean/shop/handlers/orders/orders.go:42":                  "/app/handlers/orders/orders.go",
		"app/handlers/orders.go:42":                                      "/app/handlers/orders.go",
		"/Users/jean/go/pkg/mod/github.com/acme/pay@v1.2.3/client.go:42": "/vendor/github.com/acme/pay/client.go",
		"github.com/acme/pay@v1.2.3/client.go:42":                        "/vendor/github.com/acme/pay/client.go",
		"/Users/jean/shared/billing/bill.go:42":                          "/app/billing/bill.go",
		`C:\Users\jean\shared\billing\bill.go:42`:                        "/app/billing/bill.go",
	} {
		if file, line := r.locate(location); file != want || line != 42 {
			t.Errorf("locate(%s) = %s:%d, want %s", location, file, line, want)
		}
	}
	for function, want := range map[string]string{
		"app/handlers/orders.Show":      "/app/handlers/orders/x.go",
		"app/handlers/orders.(*X).Show": "/app/handlers/orders/x.go",
		"main.main":                     "/app/cmd/web/x.go",
		"application/x.F":               "/vendor/application/x/x.go",
		"go%2elaravel%2ecom.Run":        "/vendor/go.laravel.com/x.go",
		"net/http.(*conn).serve":        "/vendor/net/http/x.go",
	} {
		if got := r.fileOf(function, "/Users/jean/any/x.go"); got != want {
			t.Errorf("fileOf(%s) = %s, want %s", function, got, want)
		}
	}
}

func TestLongTextsAreCutToTheServersLimits(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_RELEASE", strings.Repeat("é", 400))
	r.kicked.Store(true)
	r.environment = strings.Repeat("é", 200)
	laravel.Report(client.Context(), errors.New(strings.Repeat("é ", 9000)+"\xff"))
	r.drain(context.Background(), time.Second)
	got := s.to("/ingest")[0].report
	for name, c := range map[string]struct {
		text  string
		limit int
	}{"message": {got.Exception.Message, maxMessage}, "release": {got.Context["release"].(string), maxRelease}, "environment": {got.Context["environment"].(string), maxEnvironment}} {
		if n := len(c.text); n > c.limit || n < c.limit-4 || strings.Contains(c.text, "\uFFFD") {
			t.Errorf("%s has %d bytes, limit %d", name, n, c.limit)
		}
	}
}
