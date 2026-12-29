package quietguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sendDelay    = 500 * time.Millisecond  // gathers what happens together into one send
	batchWait    = 5 * time.Second         // between two batches of log lines that aren't full
	shutdownWait = 5 * time.Second         // after which a tick starts no other request
	commandWait  = 2500 * time.Millisecond // all that a one-off command ever waits, in total

	refusedPause = 5 * time.Minute  // 401, 402, 403
	networkPause = 30 * time.Second // no answer, a 5xx, a redirect
	maxTries     = 3

	maxBody = 1 << 20
	maxSeen = 1000
)

// reporter holds what waits to be sent and sends it. mu is never held during a
// request or while another log handler runs.
type reporter struct {
	settings
	client *http.Client
	next   slog.Handler

	module, mainPackage string
	roots               []string
	hidePaths           *strings.Replacer

	// hosted is true in a process that runs ticks: a server or a worker.
	hosted  atomic.Bool
	kicked  atomic.Bool
	sending chan struct{} // held by the one goroutine that sends

	mu         sync.Mutex
	pending    []described
	seen       map[place]*sighting
	exceptions lane
	logLines   lane
	dropped    int
	budget     time.Duration
	noticed    map[string]time.Time
}

// lane is the queue of one endpoint, with its own pause: a plan without logs
// refuses the log lines and takes the exceptions.
type lane struct {
	path       string
	open, shut string // around the items, joined with commas
	batch      int
	limit      int
	wait       time.Duration // between two batches that aren't full
	queue      [][]byte
	until      time.Time // the end of the pause
	next       time.Time // the end of wait
	tries      int
}

// place is what the server groups an exception by.
type place struct {
	class, file string
	line        int
}

type sighting struct {
	until   time.Time
	skipped int
}

func newReporter(s settings) *reporter {
	return &reporter{
		settings: s,
		client: &http.Client{
			Timeout: s.timeout,
			// A redirect would carry the key to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: true},
		},
		hidePaths:  strings.NewReplacer(),
		sending:    make(chan struct{}, 1),
		seen:       map[place]*sighting{},
		noticed:    map[string]time.Time{},
		exceptions: lane{path: "/ingest", batch: 1, limit: 100},
		logLines:   lane{path: "/logs", open: `{"logs":[`, shut: `]}`, batch: 100, limit: 1000, wait: batchWait},
		budget:     commandWait,
	}
}

// admit counts an occurrence at p, and reports whether to send it and how many
// before it were held back.
func (r *reporter) admit(p place) (skipped int, send bool) {
	if r.dedupe == 0 {
		return 0, true
	}
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	s, ok := r.seen[p]
	if ok && now.Before(s.until) {
		s.skipped++

		return 0, false
	}
	if !ok {
		if len(r.seen) >= maxSeen {
			r.forget(now)
		}
		s = &sighting{}
		r.seen[p] = s
	}
	skipped, s.skipped, s.until = s.skipped, 0, now.Add(r.dedupe)

	return min(skipped, 1_000_000), true
}

// forget makes room in seen: the windows that ended, or else any one.
func (r *reporter) forget(now time.Time) {
	for p, s := range r.seen {
		if now.After(s.until) {
			delete(r.seen, p)
		}
	}
	for p := range r.seen {
		if len(r.seen) < maxSeen {
			return
		}
		delete(r.seen, p)
	}
}

// enqueue adds what build returns to l, or drops it when l is full: the oldest
// reports are the ones that show how the trouble began. A full lane costs
// nothing more than this look at it, since build is what masks the content.
func (r *reporter) enqueue(l *lane, build func() any) bool {
	r.mu.Lock()
	full := len(l.queue) >= l.limit
	if full {
		r.dropped++
	}
	r.mu.Unlock()
	if full {
		return false
	}

	body, err := json.Marshal(build())
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Goroutines that found the last room together may each take one more.
	l.queue = append(l.queue, body)

	return true
}

// kick sends the queues from another goroutine, in a moment. One goroutine at
// most waits for its turn, and it takes all that is queued by then.
func (r *reporter) kick() {
	if !r.kicked.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		time.Sleep(sendDelay)
		r.sending <- struct{}{}
		defer func() { <-r.sending }()
		r.kicked.Store(false)
		r.send(context.Background(), time.Now().Add(time.Hour))
	}()
}

// flush sends the queues before a one-off command returns. All the flushes of
// the process share commandWait.
func (r *reporter) flush() {
	r.mu.Lock()
	left := r.budget
	r.mu.Unlock()

	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), left)
	defer cancel()
	r.drain(ctx, left)

	r.mu.Lock()
	r.budget -= time.Since(started)
	r.mu.Unlock()
}

// drain sends the queues now, until they are empty or paused, ctx ends, or limit
// has passed. Lines logged meanwhile leave with the next batch.
func (r *reporter) drain(ctx context.Context, limit time.Duration) {
	until := time.Now().Add(limit)
	select {
	case r.sending <- struct{}{}:
		defer func() { <-r.sending }()
		r.mu.Lock()
		r.logLines.next = time.Time{}
		r.mu.Unlock()
		r.send(ctx, until)
	case <-ctx.Done():
	case <-time.After(limit):
	}
}

// send takes the lanes in turn, so that a storm of errors doesn't hold the log
// lines back. The caller holds sending.
func (r *reporter) send(ctx context.Context, until time.Time) {
	lanes := []*lane{&r.exceptions, &r.logLines}
	for i, idle := 0, 0; idle < len(lanes) && ctx.Err() == nil && time.Now().Before(until); i++ {
		idle++
		if r.sendNext(ctx, lanes[i%len(lanes)]) {
			idle = 0
		}
	}
}

// sendNext sends the first items of l and reports whether to go on.
func (r *reporter) sendNext(ctx context.Context, l *lane) bool {
	r.mu.Lock()
	n, size := 0, 0
	for n < min(len(l.queue), l.batch) && (n == 0 || size+len(l.queue[n]) <= maxBody) {
		size += len(l.queue[n])
		n++
	}
	partial := l.wait > 0 && n < l.batch && n == len(l.queue)
	if now := time.Now(); n == 0 || now.Before(l.until) || partial && now.Before(l.next) {
		r.mu.Unlock()

		return false
	}
	body := l.open + string(bytes.Join(l.queue[:n], []byte(","))) + l.shut
	r.mu.Unlock()

	a := r.post(ctx, l.path, []byte(body))

	r.mu.Lock()
	sent, pause := true, time.Duration(0)
	switch {
	case a.ok():
		l.tries = 0
	case a.status == 401 || a.status == 402 || a.status == 403:
		sent, pause = false, refusedPause
	case a.status == http.StatusTooManyRequests:
		sent, pause = false, a.retryAfter
	case a.err != nil && !a.opened:
		sent, pause = false, networkPause
	case a.err != nil || a.status < 400 || a.status >= 500:
		// A request that timed out may have been stored, so it isn't sent twice.
		var network net.Error
		timedOut := errors.As(a.err, &network) && network.Timeout()
		l.tries++
		if sent, pause = timedOut || l.tries >= maxTries, networkPause; sent {
			l.tries = 0
		}
	}
	if sent {
		l.queue = l.queue[n:]
		if partial {
			l.next = time.Now().Add(l.wait)
			time.AfterFunc(l.wait, r.kick)
		}
	}
	if pause > 0 {
		l.until = time.Now().Add(pause)
		// A process without ticks, such as schedule:work, has nothing else to
		// start again with when no other report comes.
		time.AfterFunc(pause, r.kick)
	}
	dropped := r.dropped
	r.mu.Unlock()

	switch {
	case pause > 0:
		r.notice(fmt.Sprint(l.path, a.status), fmt.Sprintf("%s Sending to %s pauses for %s.", strings.TrimRight(a.problem(), ".")+".", l.path, pause))
	case !a.ok():
		r.notice(fmt.Sprint(l.path, a.status), a.problem())
	case dropped > 0 && r.notice("dropped", fmt.Sprintf("%d reports were dropped because the queue was full.", dropped)):
		r.mu.Lock()
		r.dropped -= dropped
		r.mu.Unlock()
	}

	return pause == 0
}

// notice writes a line for the operator, unless one about the same subject was
// written in the last five minutes: the message itself may hold a count or a
// port that changes. It goes to the application's own handler, which this
// package's handler wraps, so it is never sent.
func (r *reporter) notice(subject, message string) bool {
	now := time.Now()
	r.mu.Lock()
	last, ok := r.noticed[subject]
	again := ok && now.Sub(last) < 5*time.Minute
	if !again {
		r.noticed[subject] = now
	}
	r.mu.Unlock()

	if ctx := context.Background(); !again && r.next != nil && r.next.Enabled(ctx, slog.LevelWarn) {
		_ = r.next.Handle(ctx, slog.NewRecord(now, slog.LevelWarn, "monitor: "+message, 0))
	}

	return !again
}

type answer struct {
	status     int
	body       []byte
	retryAfter time.Duration
	err        error
	opened     bool // a connection was, so the server may have the request
}

func (a answer) ok() bool { return a.err == nil && a.status >= 200 && a.status < 300 }

// message is what the server said, for a person.
func (a answer) message() string {
	var said struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(a.body, &said)

	return cut(said.Message, 300)
}

func (r *reporter) post(ctx context.Context, path string, body []byte) answer {
	opened := false
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { opened = true }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url+"/api/v1"+path, bytes.NewReader(body))
	if err != nil {
		return answer{err: err}
	}
	req.Header.Set("Authorization", r.bearer())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "quiet-guard-laravel-go")

	res, err := r.client.Do(req)
	if err != nil {
		return answer{err: err, opened: opened}
	}
	defer res.Body.Close()
	a := answer{status: res.StatusCode, retryAfter: time.Minute}
	a.body, _ = io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if seconds, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil {
		a.retryAfter = time.Duration(min(max(seconds, 1), 300)) * time.Second
	}

	return a
}
