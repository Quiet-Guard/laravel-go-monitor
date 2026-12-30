package quietguard

import (
	"bytes"
	"context"
	"encoding"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"math"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	laravel "go.laravel.com"
	"go.laravel.com/queue"
	"go.laravel.com/schedule"
	"go.laravel.com/web"
)

// The server's limits, in characters. Texts are cut in bytes, which is never
// more.
const (
	maxClass       = 255
	maxMessage     = 8192
	maxFile        = 1024
	maxEnvironment = 100
	maxRelease     = 255
	maxChannel     = 100

	maxFrames = 50
	maxAttrs  = 50
	maxAttr   = 1024
	maxFields = 8192 // read of all the fields of a line, whose JSON the server takes up to 65,535 bytes
)

type report struct {
	Exception exception      `json:"exception"`
	Context   map[string]any `json:"context"`
	Skipped   int            `json:"skipped,omitempty"`
}

type exception struct {
	Class   string  `json:"class"`
	Message string  `json:"message"`
	File    string  `json:"file"`
	Line    int     `json:"line"`
	Trace   []frame `json:"trace,omitempty"`
}

type frame struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
}

type logLine struct {
	Level       string         `json:"level"`
	Message     string         `json:"message"`
	Context     map[string]any `json:"context,omitempty"`
	Channel     string         `json:"channel,omitempty"`
	Environment string         `json:"environment"`
	Release     string         `json:"release,omitempty"`
	LoggedAt    string         `json:"logged_at"`
}

// described is what the framework's log line says about an error that it is
// about to pass to Errors.Report, which says none of it.
type described struct {
	message, location, stack string
	work                     map[string]string // job, task, command...
}

// workKeys name the work a line belongs to, the most precise first.
var workKeys = []string{"job", "task", "step", "workflow", "tick", "command"}

// handler sees every record of the application's logger on its way to next.
type handler struct {
	r      *reporter
	next   slog.Handler
	prefix string // the open groups, such as "customer."
	attrs  []attr
}

type attr struct {
	key   string
	value slog.Value
}

// Enabled lets the framework's error lines through whatever LOG_LEVEL is.
func (h *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= slog.LevelError || h.r.logs && level >= h.r.logLevel || h.next.Enabled(ctx, level)
}

func (h *handler) Handle(ctx context.Context, record slog.Record) error {
	// Observed last: Errors.Report follows at once, however slow the
	// application's log is, so few errors ever wait for it together.
	var err error
	if h.next.Enabled(ctx, record.Level) {
		err = h.next.Handle(ctx, record)
	}
	h.observe(ctx, record)

	return err
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	with := *h
	with.next = h.next.WithAttrs(attrs)
	with.attrs = append([]attr{}, h.attrs...)
	for _, a := range attrs {
		with.attrs = append(with.attrs, attr{h.prefix + a.Key, a.Value})
	}

	return &with
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	with := *h
	with.next = h.next.WithGroup(name)
	with.prefix = h.prefix + name + "."

	return &with
}

func (h *handler) observe(ctx context.Context, record slog.Record) {
	defer func() { _ = recover() }()

	r := h.r
	source, _ := runtime.CallersFrames([]uintptr{record.PC}).Next()
	pkg := packageOf(source.Function)
	if d, ok := describe(ctx, record, pkg); ok {
		r.mu.Lock()
		// Errors.Report follows at once and takes it. One that never comes
		// must not pile up.
		if len(r.pending) >= 256 {
			r.pending = r.pending[1:]
		}
		r.pending = append(r.pending, d)
		r.mu.Unlock()

		return
	}
	// The framework's own line about each request holds its real path.
	if !r.logs || record.Level < r.logLevel || strings.HasPrefix(source.Function, "go.laravel.com/web.(*Kernel).ServeHTTP") {
		return
	}

	inCommand := false
	r.enqueue(&r.logLines, func() any {
		values := &attributes{r: r, into: map[string]any{}, left: maxFields}
		for _, a := range contextAttrs(ctx) {
			inCommand = inCommand || a.Key == "command"
			values.add(a.Key, a.Value)
		}
		for _, a := range h.attrs {
			values.add(a.key, a.value)
		}
		record.Attrs(func(a slog.Attr) bool {
			values.add(h.prefix+a.Key, a.Value)

			return true
		})
		message := r.clean(record.Message, maxMessage)
		if strings.TrimFunc(message, invisible) == "" {
			message = "(no message)" // the server refuses a blank one, and its whole batch
		}

		return logLine{
			Level:       levelName(record.Level),
			Message:     message,
			Context:     values.into,
			Channel:     cut(pkg, maxChannel),
			Environment: cut(r.environment, maxEnvironment),
			Release:     cut(r.release, maxRelease),
			LoggedAt:    record.Time.Format(time.RFC3339),
		}
	})
	r.kick()
	// Work that a command left behind may log after the command finished.
	r.settle(ctx, inCommand)
}

// invisible reports what the server trims from a text before it looks for one.
func invisible(c rune) bool {
	return unicode.In(c, unicode.White_Space, unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point) || c == '\u2800' || c == '\U0001D159'
}

// describe reads the line that web.Kernel writes just before Errors.Report.
func describe(ctx context.Context, record slog.Record, pkg string) (described, bool) {
	if record.Level != slog.LevelError || pkg != "go.laravel.com/web" {
		return described{}, false
	}
	d, reported := described{message: record.Message, work: map[string]string{}}, false
	record.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "type":
			reported = true
		case "location":
			d.location = a.Value.String()
		case "stack":
			d.stack = a.Value.String()
		}

		return true
	})
	if !reported {
		return described{}, false
	}
	for _, a := range contextAttrs(ctx) {
		for _, key := range workKeys {
			if a.Key == key && a.Value.Kind() == slog.KindString {
				d.work[key] = a.Value.String()
			}
		}
	}

	return d, true
}

// contextAttrs returns what the framework adds to a line logged with ctx: the
// request's ID, the job, task, or command, and the values of log.With.
func contextAttrs(ctx context.Context) (attrs []slog.Attr) {
	_ = web.LogHandler(collector{&attrs}).Handle(ctx, slog.Record{})
	for i, a := range attrs {
		if a.Key == "task" && a.Value.Kind() == slog.KindString {
			attrs[i].Value = slog.StringValue(taskName(a.Value.String()))
		}
	}

	return attrs
}

// taskName is the first word of a name of several and a hash of the whole: a
// scheduled command or program is named after its command line, whose arguments
// may hold a secret in any form.
func taskName(name string) string {
	words := strings.FieldsFunc(name, func(c rune) bool { return c == '=' || unicode.IsSpace(c) })
	if len(words) < 2 {
		return name
	}

	return fmt.Sprintf("%s %08x", words[0], crc32.ChecksumIEEE([]byte(name)))
}

type collector struct{ into *[]slog.Attr }

func (collector) Enabled(context.Context, slog.Level) bool { return true }
func (c collector) WithAttrs([]slog.Attr) slog.Handler     { return c }
func (c collector) WithGroup(string) slog.Handler          { return c }
func (c collector) Handle(_ context.Context, record slog.Record) error {
	record.Attrs(func(a slog.Attr) bool {
		*c.into = append(*c.into, a)

		return true
	})

	return nil
}

// report is the Errors.Report hook, which receives every error the framework
// reports, after its log line. It never waits for the network, except in a
// one-off command that is about to end.
func (r *reporter) report(ctx context.Context, err error) {
	defer func() { _ = recover() }()
	if err == nil || isOwn(err) {
		return
	}

	message := err.Error()
	d := r.describedAs(message)
	e := exception{Class: cut(className(err), maxClass)}
	fields := r.context(time.Now())
	for key, name := range d.work {
		fields[key] = r.clean(name, maxClass)
	}
	route := ""
	if request, ok := ctx.(*web.Request); ok {
		route = request.Route().URI
		fields["method"] = cut(request.Method, 20)
		if route != "" {
			fields["route"] = cut(route, maxClass)
		}
	}

	switch trace := r.parseStack(d.stack); {
	case len(trace) > 0:
		e.Trace, e.File, e.Line = trace, trace[0].File, trace[0].Line
	case d.location != "":
		e.File, e.Line = r.locate(d.location)
	default:
		if e.File, e.Line = r.reportedFrom(); e.File == "" {
			e.File = r.nameless(route, d.work)
		}
	}
	e.File = cut(e.File, maxFile)

	at := place{e.Class, e.File, e.Line}
	skipped, send := r.admit(at)
	if !send {
		return
	}
	if !r.enqueue(&r.exceptions, func() any {
		e.Message = r.clean(message, maxMessage)

		return report{e, fields, skipped}
	}) {
		r.putBack(at, skipped+1)
	}
	r.kick()
	r.settle(ctx, true)
}

// describedAs takes the latest line with this message. Two goroutines that fail
// with the same words at once may swap lines, and both are still sent.
func (r *reporter) describedAs(message string) described {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.pending) - 1; i >= 0; i-- {
		if d := r.pending[i]; d.message == message {
			r.pending = append(r.pending[:i:i], r.pending[i+1:]...)

			return d
		}
	}

	return described{}
}

// putBack counts occurrences whose report was dropped, for the next one.
func (r *reporter) putBack(at place, count int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.seen[at]; ok {
		s.skipped, s.until = s.skipped+count, time.Time{}
	}
}

// settle makes sure that a one-off command sends before it returns. Within the
// command, that is when it finishes. The error that ended it is reported after
// that, and so is sent now, when last.
func (r *reporter) settle(ctx context.Context, last bool) {
	if _, ok := laravel.CurrentHost(ctx); ok {
		r.hosted.Store(true)
	}
	// A request can be served outside of any host, by a server of the
	// application's own, and must not wait either.
	if r.hosted.Load() || web.RequestID(ctx) != "" {
		return
	}
	if !r.flushWhenFinished(ctx) && last {
		r.flush()
	}
}

type flushKey struct{}

// flushWhenFinished reports false when ctx has no unit of work, or one that
// has finished, for which OnFinishFor panics.
func (r *reporter) flushWhenFinished(ctx context.Context) (ok bool) {
	defer func() { ok = recover() == nil }()
	laravel.OnFinishFor(ctx, flushKey{}, func(context.Context) error {
		r.flush()

		return nil
	})

	return
}

func (r *reporter) context(now time.Time) map[string]any {
	c := map[string]any{"environment": cut(r.environment, maxEnvironment), "occurred_at": now.Format(time.RFC3339)}
	if r.release != "" {
		c["release"] = cut(r.release, maxRelease)
	}

	return c
}

// nameless stands for a file when nothing says where the error came from, so
// that errors of a common type, such as *errors.errorString, stay apart. The
// server groups by what follows the last /app/, /src/, or /vendor/, so the name
// itself has no slash.
func (r *reporter) nameless(route string, work map[string]string) string {
	file := "unknown"
	if route != "" {
		file = "route " + route
	}
	for _, key := range workKeys {
		if name := work[key]; name != "" {
			file = key + " " + r.clean(name, maxClass)

			break
		}
	}

	return "/app/" + strings.ReplaceAll(file, "/", "|")
}

// className is the Go type of the error that caused err, looking through the
// wrappers that only add words, a status, or a stack.
func className(err error) string {
	for {
		var cause error
		switch e := err.(type) {
		case *web.Error:
			cause = e.Err
		case *web.PanicError:
			cause, _ = e.Value.(error)
		case *queue.PanicError:
			cause, _ = e.Value.(error)
		case *schedule.PanicError:
			cause, _ = e.Value.(error)
		default:
			if fmt.Sprintf("%T", err) == "*fmt.wrapError" {
				cause = errors.Unwrap(err)
			}
		}
		if cause == nil {
			return fmt.Sprintf("%T", err)
		}
		err = cause
	}
}

// reportedFrom returns where the application called laravel.Report or
// Request.Report, which the framework's line leaves out.
func (r *reporter) reportedFrom() (string, int) {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		f, more := frames.Next()
		if !more {
			return "", 0
		}
		if name := unescape(f.Function); name == "go.laravel.com.Report" || name == "go.laravel.com/web.(*Request).Report" {
			f, _ = frames.Next()

			return r.fileOf(f.Function, f.File), f.Line
		}
	}
}

// parseStack reads the text of debug.Stack, whose first frame is the one that
// panicked. The arguments, which are addresses, are left out.
func (r *reporter) parseStack(stack string) []frame {
	var trace []frame
	lines := strings.Split(stack, "\n")
	for i := 0; i+1 < len(lines) && len(trace) < maxFrames; i++ {
		file, ok := strings.CutPrefix(lines[i+1], "\t")
		if !ok {
			continue
		}
		function, created := strings.CutPrefix(lines[i], "created by ")
		if created {
			function, _, _ = strings.Cut(function, " in goroutine ")
		} else if at := strings.LastIndexByte(function, '('); at > 0 {
			function = function[:at]
		}
		file, line := splitLine(file)
		name := unescape(function)
		trace = append(trace, frame{
			File:     cut(r.fileOf(function, file), maxFile),
			Line:     line,
			Function: cut(name[strings.LastIndexByte(name, '/')+1:], maxClass),
		})
		i++
	}

	return trace
}

// splitLine reads "/srv/app/main.go:42 +0x1d".
func splitLine(location string) (file string, line int) {
	location, _, _ = strings.Cut(location, " +0x")
	at := strings.LastIndexByte(location, ':')
	if at < 0 {
		return location, 0
	}
	line, _ = strconv.Atoi(location[at+1:])

	return location[:at], line
}

// fileOf names a file by the package of the function in it, so nothing of the
// machine that built the binary is left. The application's files are in /app/
// and every other one in /vendor/, as the server reads them.
func (r *reporter) fileOf(function, file string) string {
	pkg, base := packageOf(function), path.Base(strings.ReplaceAll(file, `\`, "/"))
	if pkg == "main" {
		pkg = r.mainPackage
	}
	if inside, ok := strings.CutPrefix(pkg, r.module); ok && r.module != "" && (inside == "" || inside[0] == '/') {
		return "/app" + inside + "/" + base
	}

	return "/vendor/" + pkg + "/" + base
}

var moduleVersion = regexp.MustCompile(`@v[^/]+`)

// locate does the same for a location, which comes without a function.
func (r *reporter) locate(location string) (string, int) {
	file, line := splitLine(strings.ReplaceAll(location, `\`, "/"))
	for _, root := range r.roots {
		if inside, ok := strings.CutPrefix(file, root); ok {
			return "/app/" + inside, line
		}
	}
	if at := strings.LastIndex(file, "/pkg/mod/"); at >= 0 {
		file = file[at+len("/pkg/mod/"):]
	} else if strings.HasPrefix(file, "/") || strings.Contains(file, ":") {
		// A module outside of the application's: its directory and its name.
		return "/app/" + path.Base(path.Dir(file)) + "/" + path.Base(file), line
	}

	return "/vendor/" + moduleVersion.ReplaceAllString(file, ""), line
}

// packageOf returns the import path of a function's package.
func packageOf(function string) string {
	slash := strings.LastIndexByte(function, '/') + 1
	dot := strings.IndexByte(function[slash:], '.')
	if dot < 0 {
		return ""
	}

	return unescape(function[:slash+dot])
}

// unescape undoes the linker's %2e for a dot in the last part of an import path.
func unescape(name string) string {
	if plain, err := url.PathUnescape(name); err == nil {
		return plain
	}

	return name
}

func levelName(level slog.Level) string {
	switch {
	case level < slog.LevelInfo:
		return "debug"
	case level < slog.LevelWarn:
		return "info"
	case level < slog.LevelError:
		return "warning"
	}

	return "error"
}

// attributes flattens a line's fields into dotted names, masked by name and
// then by shape. It reads no more than left bytes, whatever the values hold.
type attributes struct {
	r    *reporter
	into map[string]any
	left int

	option bool // the last text read is a secret option, and the next one its value
}

func (a *attributes) full() bool { return len(a.into) >= maxAttrs || a.left <= 0 }

func (a *attributes) add(key string, value slog.Value) {
	if a.full() {
		return
	}
	// Such as Error called on a nil pointer: the rest of the line still leaves.
	defer func() {
		if recover() != nil {
			a.into[a.r.clean(key, maxClass)] = fmt.Sprintf("%T", value.Any())
		}
	}()
	value = value.Resolve()
	switch value.Kind() {
	case slog.KindGroup:
		// A group without a name adds its fields to the one around it.
		if key != "" && !strings.HasSuffix(key, ".") {
			key += "."
		}
		for _, inner := range value.Group() {
			a.add(key+inner.Key, inner.Value)
		}
	case slog.KindDuration, slog.KindTime:
		a.set(key, value.String())
	case slog.KindAny:
		if err, ok := value.Any().(error); ok {
			a.set(key, err.Error())

			return
		}
		// A struct is read as the JSON it would be written as, to mask its
		// fields by name too, and no further than there is room for.
		written, before := &head{left: a.left}, len(a.into)
		_ = jsonv2.MarshalWrite(written, value.Any(), asJSON)
		decoder := json.NewDecoder(bytes.NewReader(written.text))
		decoder.UseNumber()
		if a.flatten(key, decoder); len(a.into) == before {
			a.set(key, fmt.Sprintf("%T", value.Any()))
		}
	default:
		a.set(key, value.Any())
	}
}

// asJSON writes an address as its text, and bytes as their number, since
// base64 would hide what they hold from the masking.
var asJSON = jsonv2.JoinOptions(json.DefaultOptionsV1(), jsonv2.Deterministic(false), jsonv2.WithMarshalers(jsonv2.JoinMarshalers(
	jsonv2.MarshalToFunc(func(e *jsontext.Encoder, s string) error { return e.WriteToken(jsontext.String(shorten(s, 2*maxAttr))) }),
	jsonv2.MarshalToFunc(func(e *jsontext.Encoder, u *url.URL) error { return e.WriteToken(jsontext.String(u.String())) }),
	jsonv2.MarshalToFunc(func(e *jsontext.Encoder, value any) error {
		switch value.(type) {
		case json.Marshaler, jsonv2.MarshalerTo, encoding.TextMarshaler:
			return errors.ErrUnsupported // its own text, such as a UUID or an IP address
		}
		v := reflect.Indirect(reflect.ValueOf(value))
		if k := v.Kind(); k != reflect.Slice && k != reflect.Array || v.Type().Elem().Kind() != reflect.Uint8 {
			return errors.ErrUnsupported
		}

		return e.WriteToken(jsontext.String(fmt.Sprintf("%s, %d bytes", strings.ReplaceAll(v.Type().String(), "uint8", "byte"), v.Len())))
	}),
)))

// head keeps the start of what is written to it, up to the last whole value
// that fits, then stops the writer.
type head struct {
	text []byte
	left int
}

func (s *head) Write(p []byte) (int, error) {
	if len(p) < s.left {
		s.text, s.left = append(s.text, p...), s.left-len(p)

		return len(p), nil
	}
	s.text = append(s.text, p[:s.left]...)
	s.text, s.left = s.text[:bytes.LastIndexByte(s.text, ',')+1], 0

	return 0, io.ErrShortWrite
}

// flatten reads the next value of decoder and reports whether to go on.
func (a *attributes) flatten(key string, decoder *json.Decoder) bool {
	token, err := decoder.Token()
	if err != nil || a.full() {
		return false
	}
	open, nested := token.(json.Delim)
	if !nested {
		if text, ok := token.(string); ok {
			token = a.argument(text)
		} else if a.option {
			token, a.option = scrubbed, false
		}
		a.set(key, token)

		return true
	}
	for i := 0; decoder.More(); i++ {
		name := strconv.Itoa(i)
		if open == '{' {
			token, _ := decoder.Token()
			name, _ = token.(string)
		}
		if !a.flatten(key+"."+name, decoder) {
			return false
		}
	}
	_, err = decoder.Token()

	return err == nil
}

// cardNumber leaves out the times in milliseconds, microseconds, and
// nanoseconds: one in ten passes Luhn too.
var cardNumber = regexp.MustCompile(`^(?:[2-6][0-9]{13,15}|1[0-9]{14})$`)

// argument masks the secret options of a command logged as the list of its
// arguments, each of which is read alone.
func (a *attributes) argument(s string) string {
	isValue := a.option && !strings.HasPrefix(s, "--")
	name, _, assigned := strings.Cut(s, "=")
	secret := strings.HasPrefix(name, "-") && !strings.ContainsAny(name, " \t\r\n") && sensitive(name)
	a.option = secret && !assigned && !isValue
	switch {
	case isValue:
		return scrubbed
	case secret && assigned:
		return name + "=" + scrubbed
	}

	return s
}

func (a *attributes) set(key string, value any) {
	if key == "" {
		return
	}
	if a.left -= min(len(key), 2*maxClass); a.left <= 0 {
		return
	}
	switch v := value.(type) {
	case string:
		v = shorten(v, min(2*maxAttr, a.left))
		a.left -= len(v)
		// A form (password=x&token=y) is read as what follows the ? of an address.
		value = strings.TrimPrefix(a.r.clean("&"+maskNames(v), maxAttr+1), "&")
	case json.Number:
		if a.left -= len(v); len(v) > maxAttr || a.left < 0 {
			value = truncated
		}
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			value = strconv.FormatFloat(v, 'g', -1, 64)
		}
	}
	if _, isText := value.(string); !isText {
		if written, _ := json.Marshal(value); cardNumber.Match(written) && luhn(string(written)) {
			value = mask("card")
		}
	}
	if sensitive(key) {
		value = scrubbed
	}
	a.into[a.r.clean(key, maxClass)] = value
}
