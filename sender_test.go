package quietguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"
)

// slowLog is the output of a log that takes a while to write, such as a disk
// or a pipe that a crowd is waiting for.
type slowLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *slowLog) Write(line []byte) (int, error) {
	time.Sleep(time.Millisecond)
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.text.Write(line)
}

func (l *slowLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.text.String()
}

func TestABurstOfTheSameErrorIsOneIssue(t *testing.T) {
	for range 5 {
		s := newServer(t, nil)
		m := New()
		o := options(m)
		o.Logger = slog.New(slog.NewTextHandler(&slowLog{}, nil))
		client := laraveltest.New(t, o, environment(s, "MONITOR_DEDUPE_SECONDS", "60"))
		client.Get("/api/missing")
		m.r.kicked.Store(true)

		start := make(chan struct{})
		var all sync.WaitGroup
		for range 60 {
			browser := client.NewBrowser()
			all.Go(func() { <-start; browser.Post("/api/orders/1", nil) })
		}
		close(start)
		all.Wait()
		m.r.drain(context.Background(), 5*time.Second)

		got := s.to("/ingest")
		if len(got) != 1 || got[0].report.Exception.Line == 0 {
			t.Fatalf("%d reports, the last one from %s:%d", len(got), got[len(got)-1].report.Exception.File, got[len(got)-1].report.Exception.Line)
		}
		if len(m.r.pending) != 0 {
			t.Errorf("%d lines still wait for an error that was reported", len(m.r.pending))
		}
	}
}

func TestASlowServerDoesNotPileGoroutinesUp(t *testing.T) {
	answer := make(chan struct{})
	s := newServer(t, func(w http.ResponseWriter, _ *http.Request) { <-answer; w.WriteHeader(http.StatusAccepted) })
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	client.logger.Warn("first")
	s.wait(t, "/logs", 1)
	for range 30 {
		client.logger.Warn("another")
		time.Sleep(sendDelay / 10)
	}
	stacks := make([]byte, 1<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	// One sends, and one waits for its turn.
	if n := bytes.Count(stacks, []byte("created by github.com/Quiet-Guard/laravel-go-monitor.(*reporter).kick ")); n == 0 || n > 2 {
		t.Errorf("%d goroutines behind the slow server", n)
	}
	close(answer)
	r.drain(context.Background(), time.Second)
	if got := s.to("/logs"); len(got) != 2 || len(got[1].logs) != 30 {
		t.Errorf("%d requests", len(got))
	}
}

func TestSendingStartsAgainAfterAPause(t *testing.T) {
	var calls atomic.Int64
	s := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)

			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	r := newReporter(settings{url: s.URL, bearer: func() string { return "" }, timeout: time.Second})
	r.hosted.Store(true) // and no tick, as in schedule:work
	r.report(context.Background(), errors.New("held back"))
	s.wait(t, "/ingest", 2)
}

func TestLogLinesDoNotWaitForAStormOfErrors(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true", "MONITOR_DEDUPE_SECONDS", "0")
	r.hosted.Store(true)
	r.kicked.Store(true)
	for i := range 20 {
		r.report(context.Background(), fmt.Errorf("error %d", i))
	}
	client.logger.Warn("a line")
	r.drain(context.Background(), 5*time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) != 21 || !strings.HasSuffix(s.requests[1].path, "/logs") {
		t.Errorf("the line isn't the second of the %d requests", len(s.requests))
	}
}

func TestDroppedReportsAreToldOnceInFiveMinutes(t *testing.T) {
	s := newServer(t, nil)
	var notices slowLog
	r := newReporter(settings{url: s.URL, bearer: func() string { return "" }, timeout: time.Second})
	r.next = slog.NewTextHandler(&notices, nil)
	r.hosted.Store(true)
	r.kicked.Store(true)
	storm := func(extra int) {
		for range r.exceptions.limit + extra {
			r.report(context.Background(), errors.New("storm"))
		}
		r.drain(context.Background(), 10*time.Second)
	}
	storm(3)
	storm(4)
	storm(5)
	if got := strings.Count(notices.String(), "were dropped"); got != 1 {
		t.Fatalf("told %d times:\n%s", got, notices.String())
	}
	// What was not told is still counted, and what was told is not again.
	if !strings.Contains(notices.String(), "3 reports were dropped") || r.dropped != 9 {
		t.Errorf("%d still to tell, after:\n%s", r.dropped, notices.String())
	}
}

func TestABatchStaysUnderTheServersCeiling(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	r.kicked.Store(true)
	const lines = 200
	for range lines {
		client.logger.Warn("x" + strings.Repeat("\x01", maxMessage-1)) // six bytes each once encoded
	}
	r.drain(context.Background(), 10*time.Second)
	total := 0
	for _, got := range s.to("/logs") {
		total += len(got.logs)
		if len(got.raw) > maxBody+200 {
			t.Errorf("a body of %d bytes", len(got.raw))
		}
	}
	if total != lines {
		t.Errorf("%d lines, want %d", total, lines)
	}
}

func TestTheCountOfRepeatsIsBounded(t *testing.T) {
	r := newReporter(settings{dedupe: time.Minute})
	at := place{class: "a"}
	r.admit(at)
	r.putBack(at, 5_000_000)
	if skipped, _ := r.admit(at); skipped != 1_000_000 {
		t.Errorf("skipped is %d, which the server refuses", skipped)
	}
}

func TestStoppingSendsWhatIsLeft(t *testing.T) {
	s, m := newServer(t, nil), New()
	o := options(m)
	o.Env = config.NewEnv(map[string]string{
		"APP_ENV": "testing", "APP_KEY": crypt.GenerateKey(crypt.AES256CBC), "MONITOR_URL": s.URL, "MONITOR_KEY": testKey, "MONITOR_ENVIRONMENTS": "testing",
	})
	app, err := laravel.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	reader, writer := io.Pipe()
	stopped := make(chan error, 1)
	go func() {
		stopped <- app.Call(ctx, console.New(nil, writer, writer), "serve", "--host=127.0.0.1", "--port=0")
		_ = writer.Close()
	}()
	banner := make([]byte, 256)
	n, err := reader.Read(banner)
	if err != nil {
		t.Fatalf("the server didn't start: %v", <-stopped)
	}
	go func() { _, _ = io.Copy(io.Discard, reader) }()
	_, address, _ := strings.Cut(string(banner[:n]), "`")
	address, _, _ = strings.Cut(address, "`")

	m.r.kicked.Store(true) // nothing sends but the tick
	answer, err := http.Get(address + "/api/panic")
	if err != nil {
		t.Fatal(err)
	}
	_ = answer.Body.Close()
	if n := len(s.to("/ingest")); n != 0 {
		t.Fatalf("%d reports before the end", n)
	}
	stop()
	<-stopped
	if n := len(s.to("/ingest")); n != 1 {
		t.Errorf("%d reports after the end, want 1", n)
	}
}

func TestAConnectionThatNeverOpensKeepsTheReport(t *testing.T) {
	r := newReporter(settings{url: "http://127.0.0.1:9", bearer: func() string { return "" }, timeout: 20 * time.Millisecond})
	r.client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done() // the packets are dropped

		return nil, ctx.Err()
	}}
	r.hosted.Store(true)
	r.kicked.Store(true)
	r.report(context.Background(), errors.New("kept"))
	for try := range maxTries + 1 {
		r.exceptions.until = time.Time{}
		r.drain(context.Background(), time.Second)
		if len(r.exceptions.queue) != 1 {
			t.Fatalf("the report is lost after %d tries", try+1)
		}
	}
}

func TestSteadyLinesLeaveTogether(t *testing.T) {
	s := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusAccepted)
	})
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	const lines = 120 // six seconds
	for range lines {
		client.logger.Warn("steady")
		time.Sleep(50 * time.Millisecond)
	}
	r.drain(context.Background(), 5*time.Second)
	got, total, sizes := s.to("/logs"), 0, []int{}
	for _, request := range got {
		total += len(request.logs)
		sizes = append(sizes, len(request.logs))
	}
	t.Logf("%d calls: %v", len(got), sizes)
	if total != lines || len(got) > 4 {
		t.Errorf("%d lines in %d calls: %v", total, len(got), sizes)
	}
}

func TestALineHeldBackLeavesOnItsOwn(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	r.logLines.wait = 1200 * time.Millisecond
	client.logger.Warn("at once")
	s.wait(t, "/logs", 1)
	client.logger.Warn("held back") // and nothing more is logged
	time.Sleep(sendDelay + 200*time.Millisecond)
	if n := len(s.to("/logs")); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
	s.wait(t, "/logs", 2)
}
