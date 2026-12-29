package quietguard

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/log"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"
	"go.laravel.com/web"
)

// logged returns the lines the server receives when write is done.
func logged(t *testing.T, write func(log *slog.Logger)) []logLine {
	t.Helper()
	s := newServer(t, nil)
	_, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	r.kicked.Store(true)
	write(slog.New(&handler{r: r, next: slog.DiscardHandler}))
	r.drain(context.Background(), 5*time.Second)
	var lines []logLine
	for _, got := range s.to("/logs") {
		lines = append(lines, got.logs...)
	}

	return lines
}

func contextOf(t *testing.T, args ...any) map[string]any {
	t.Helper()
	lines := logged(t, func(log *slog.Logger) { log.Warn("a line", args...) })
	if len(lines) != 1 {
		t.Fatalf("%d lines, want 1", len(lines))
	}

	return lines[0].Context
}

func TestABlankLineIsNamed(t *testing.T) {
	blanks := []string{"", " \t\n", "\x00", "\u00a0\u200b\u2060", "\u2800\u3164"}
	for i, line := range logged(t, func(log *slog.Logger) {
		for _, blank := range blanks {
			log.Warn(blank)
		}
	}) {
		if line.Message != "(no message)" {
			t.Errorf("%q leaves as %q", blanks[i], line.Message)
		}
	}
}

func TestGroupsNameTheirFields(t *testing.T) {
	line := logged(t, func(log *slog.Logger) {
		log.WithGroup("a").With("x", 1).WithGroup("b").Warn("a line", "y", 2,
			slog.Group("", slog.Int("inline", 3)), slog.Group("c", slog.Int("z", 4)))
	})[0]
	if got := fmt.Sprint(line.Context); got != "map[a.b.c.z:4 a.b.inline:3 a.b.y:2 a.x:1]" {
		t.Error(got)
	}
}

func TestTheFrameworksAccessLineStaysHere(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true", "MONITOR_LOG_LEVEL", "debug", "LOG_LEVEL", "debug")
	r.kicked.Store(true)
	client.Get("/api/missing")
	client.logger.Debug("mine")
	r.drain(context.Background(), time.Second)
	got := s.to("/logs")
	if len(got) != 1 || len(got[0].logs) != 1 || got[0].logs[0].Message != "mine" {
		t.Errorf("got %+v", got)
	}
}

func TestStandInNamesKeepIssuesApart(t *testing.T) {
	s, m := newServer(t, nil), New()
	o := options(m)
	o.Routes.API = func(route *routing.Router, _ *config.Config) {
		for _, uri := range []string{"/one/app/settings", "/two/app/settings"} {
			route.Get(uri, func(r *web.Request) *web.Response {
				m.r.report(r, errors.New("the same")) // without its log line

				return web.Text("")
			})
		}
	}
	client := start(t, o, environment(s))
	client.Get("/api/one/app/settings")
	client.Get("/api/two/app/settings")
	got := s.wait(t, "/ingest", 2)
	if a, b := got[0].report.Exception.File, got[1].report.Exception.File; a != "/app/route |api|one|app|settings" || b != "/app/route |api|two|app|settings" {
		t.Errorf("%s and %s", a, b)
	}
}

func TestTheNameOfTheWorkIsMaskedInTheFile(t *testing.T) {
	s := newServer(t, nil)
	r := newReporter(settings{url: s.URL, bearer: func() string { return "" }, timeout: time.Second})
	r.hosted.Store(true)
	r.pending = []described{{message: "failed", work: map[string]string{"step": "invoice jean@example.fr app/src/x"}}}
	r.report(context.Background(), errors.New("failed"))
	if got := s.wait(t, "/ingest", 1)[0].report.Exception.File; got != "/app/step invoice [redacted:email] app|src|x" {
		t.Error(got)
	}
}

func TestLinesOfWorkLeftByACommandAreSent(t *testing.T) {
	s, m := newServer(t, nil), New()
	o := options(m)
	var left context.Context
	o.Commands = append(o.Commands, command{"demo:left", func(ctx context.Context) error {
		left = ctx

		return nil
	}})
	client := start(t, o, environment(s, "MONITOR_LOGS_ENABLED", "true"))
	client.Command("demo:left")
	client.logger.WarnContext(left, "after the end")
	if n := len(s.to("/logs")); n != 1 {
		t.Errorf("%d requests by the time the line is written, want 1", n)
	}
}

func TestTextThatHoldsJSONIsMaskedByName(t *testing.T) {
	for in, want := range map[string]string{
		`{"password":"hunter2","deep":{"list":[{"api_key":"k1"}]},"n":12345678901234567890}`: `{"deep":{"list":[{"api_key":"[scrubbed]"}]},"n":12345678901234567890,"password":"[scrubbed]"}`,
		` [{"token":"abc"},"<b>"]`:                                 `[{"token":"[scrubbed]"},"<b>"]`,
		`{"inner":"{\"password\":\"x\"}"}`:                         `{"inner":"{\"password\":\"[scrubbed]\"}"}`,
		`{ "id" : 1,  "name":"kept as it is"}`:                     `{ "id" : 1,  "name":"kept as it is"}`,
		`{"password":"hunter2`:                                     `[scrubbed]`,
		`{"pass\u0077ord" : "hunter2`:                              `[scrubbed]`,
		`{not json at all`:                                         `{not json at all`,
		`["` + strings.Repeat("x", 5000) + `",{"password":"far"}]`: `["` + truncated,
		`{"password":"near", "x":"` + strings.Repeat("x", 5000):    `[scrubbed]`,
	} {
		if got := contextOf(t, "body", in)["body"]; got != want {
			t.Errorf("%.80s\n got %.200v\nwant %.200s", in, got, want)
		}
	}
}

func TestAddressesAndFormsAreMasked(t *testing.T) {
	address, _ := url.Parse("postgres://app:hunter2@db/x?token=abc")
	type service struct {
		DSN  *url.URL
		Next url.URL
	}
	for name, row := range map[string]struct {
		value any
		field string
		want  string
	}{
		"pointer":  {address, "v", "postgres://app:[redacted:password]@db/x?token=[scrubbed]"},
		"value":    {*address, "v", "postgres://app:[redacted:password]@db/x?token=[scrubbed]"},
		"nested":   {service{DSN: address}, "v.DSN", "postgres://app:[redacted:password]@db/x?token=[scrubbed]"},
		"embedded": {service{Next: *address}, "v.Next", "postgres://app:[redacted:password]@db/x?token=[scrubbed]"},
		"form":     {"password=hunter2&page=2&token=t", "v", "password=[scrubbed]&page=2&token=[scrubbed]"},
		"fragment": {"https://app.test/cb#access_token=abc&state=1", "v", "https://app.test/cb#access_token=[scrubbed]&state=1"},
	} {
		if got := contextOf(t, "v", row.value)[row.field]; got != row.want {
			t.Errorf("%s: got %v, want %s", name, got, row.want)
		}
	}
}

func TestBytesAreCounted(t *testing.T) {
	got := contextOf(t, "raw", []byte("password=hunter2"), "in", struct{ Body []byte }{[]byte("secret")})
	if got["raw"] != "[]byte, 16 bytes" || got["in.Body"] != "[]byte, 6 bytes" {
		t.Error(got)
	}
}

func TestAHostileLineIsBounded(t *testing.T) {
	long := make([]string, 2_000_000)
	for i := range long {
		long[i] = "jean@example.fr"
	}
	many := make([]any, 0, 200)
	for i := range 100 {
		many = append(many, fmt.Sprintf("field%d", i), strings.Repeat("\x01/é@", 100_000))
	}
	for name, args := range map[string][]any{
		"a long list":        {"list", long},
		"a list in a struct": {"in", struct{ List []string }{long}},
		"a list in a map":    {"in", map[string]any{"list": long}},
		"many long texts":    many,
		"a long key":         {strings.Repeat("k", 5_000_000), 1},
		"a long number":      {"n", json.Number(strings.Repeat("9", 1_000_000)), "m", []json.Number{json.Number(strings.Repeat("9", 9000))}},
	} {
		lines := logged(t, func(log *slog.Logger) {
			started := time.Now()
			log.Warn("a line", args...)
			if took := time.Since(started); took > 100*time.Millisecond { // a few ms, without the race detector
				t.Errorf("%s: took %s", name, took)
			} else {
				t.Logf("%s: %s", name, took)
			}
		})
		// As PHP writes it to measure it: six bytes for each unit outside of ASCII.
		size := 0
		raw, _ := json.Marshal(lines[0].Context)
		for _, c := range string(raw) {
			switch {
			case c > 0xffff:
				size += 12
			case c > 0x7f:
				size += 6
			case c == '/':
				size += 2
			default:
				size++
			}
		}
		if size > 65_535 {
			t.Errorf("%s: a context of %d bytes, which the server cuts", name, size)
		}
		if strings.HasPrefix(name, "a list") && len(lines[0].Context) < 10 {
			t.Errorf("%s: only %v is left", name, lines[0].Context)
		}
	}
}

// costly counts how many times it is read.
type costly struct{ read *int }

func (c costly) LogValue() slog.Value { *c.read++; return slog.StringValue("x") }

func TestAFullQueueReadsNothing(t *testing.T) {
	read := 0
	s := newServer(t, nil)
	_, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true")
	log := slog.New(&handler{r: r, next: slog.DiscardHandler})
	r.kicked.Store(true)
	r.logLines.limit = 2
	for range 5 {
		log.Warn("a line", "v", costly{&read})
	}
	if read != 2 || r.dropped != 3 {
		t.Errorf("read %d times and dropped %d, want 2 and 3", read, r.dropped)
	}
}

func TestAReportedErrorNoLongerWaits(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_DEDUPE_SECONDS", "0")
	r.kicked.Store(true)
	for range 3 {
		client.Get("/api/panic")
	}
	if len(r.pending) != 0 {
		t.Errorf("%d lines wait for an error that was reported", len(r.pending))
	}
}

func TestAValueThatCannotBeReadIsNamedByItsType(t *testing.T) {
	type page string
	got := contextOf(t, "channel", struct{ C chan int }{}, "long", struct{ Page page }{page(strings.Repeat("x", 2*maxFields))}, "after", 1)
	if fmt.Sprint(got) != "map[after:1 channel:struct { C chan int } long:struct { Page quietguard.page }]" {
		t.Error(got)
	}
}

func TestNoPartOfASecretSurvivesTheCut(t *testing.T) {
	jwt := func(size int) string {
		return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + strings.Repeat("Sig9", size/4)
	}
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("MIIESecretSecretSecretSecretSecret\n", 700) + "-----END PRIVATE KEY-----"
	fill := func(size int) string { return strings.Repeat("word ", size/5) }
	// Each text is read up to 2 KB as a field and up to 16 KB as a message, and
	// the last word starts at every place around that.
	texts := map[string]string{
		"token":        jwt(2374),
		"bearer":       "Bearer " + jwt(2374),
		"header":       "Authorization: Bearer " + jwt(20_000),
		"two tokens":   "access=" + jwt(1000) + " refresh=" + jwt(1000),
		"address":      jwt(1900) + " postgres://app:hunter2" + strings.Repeat("s", 200) + "@db/x",
		"key":          "key " + key,
		"JSON":         `{"n":1,"password":"Sig9 ` + fill(3000) + `"}`,
		"form":         "a=1&password=" + strings.Repeat("Sig9", 5000),
		"long address": "postgres://app:" + strings.Repeat("hunter2", 30) + "@db/x " + jwt(20_000),
	}
	for shift := range 24 {
		for name, secret := range map[string]string{
			"card": "4111 1111 1111 1111", "phone": "06 12 34 56 78", "IBAN": "FR14 2004 1010 0505 0001 3M02 606", "dsn": "postgres://app:hunter2secret@db/x", "aws": "AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		} {
			for _, limit := range []int{2 * maxAttr, maxMessage + slack} {
				// Masks shorten the text, so that its end is kept.
				before := strings.Repeat("a@"+strings.Repeat("b", 90)+".fr ", limit/96)
				texts[fmt.Sprint(name, shift, limit)] = before[:len(before)-96] + strings.Repeat("x", 110-shift) + " " + secret
				texts[fmt.Sprint(name, " after a colon", shift, limit)] = before[:len(before)-96] + strings.Repeat("x", 110-shift) + " card:" + secret
				texts[fmt.Sprint(name, " in the middle", shift, limit)] = before[:len(before)-96] + strings.Repeat("x", 24-shift) + " " + secret + strings.Repeat(" and more", 20)
			}
		}
	}
	leaks := []string{"Sig9", "hunter2", "MIIE", "4111", "1111", "06 1", "FR14", "2004", "wJal", "AKIA"}
	check := func(name, got string) {
		for _, leak := range leaks {
			if at := strings.Index(got, leak); at >= 0 {
				t.Errorf("%s: %q leaves, in ...%q", name, leak, got[max(0, at-40):min(len(got), at+40)])
			}
		}
	}
	for name, text := range texts {
		check(name+" in a field", fmt.Sprint(contextOf(t, "v", text)))
		check(name+" in a struct", fmt.Sprint(contextOf(t, "v", struct{ V []string }{[]string{text}})))
		check(name+" in an error", fmt.Sprint(contextOf(t, "v", errors.New(text))))
		if name != "JSON" && name != "form" { // names are read in fields only
			check(name+" in a message", logged(t, func(log *slog.Logger) { log.Warn(text) })[0].Message)
		}
	}
	for shift := range 40 {
		long := strings.Repeat("w ", 1000-shift)
		check("the end of the budget", fmt.Sprint(contextOf(t, "a", long, "b", long, "c", long, "d", long, "dsn", "postgres://app:hunter2secret@db/x")))
	}
	if got := contextOf(t, "v", fill(3000)+"end")["v"].(string); len(got) != maxAttr {
		t.Errorf("%d bytes are left of a plain text", len(got))
	}
	if got := contextOf(t, "v", strings.Repeat("x", 5000))["v"]; got != truncated {
		t.Errorf("got %v", got)
	}
}

func TestAProgramsArgumentsStayHere(t *testing.T) {
	s, m := newServer(t, nil), New()
	o := options(m)
	o.Schedule = func(_ context.Context, tasks *schedule.Schedule) {
		tasks.Exec("no-such-program", "--password=hunter2", "--host", "db").EveryMinute()
		tasks.Exec("no-such-program", "--password", "hunter2", "--host", "other").EveryMinute()
	}
	client := start(t, o, environment(s, "MONITOR_LOGS_ENABLED", "true"))
	client.Command("schedule:run")
	m.r.drain(context.Background(), time.Second)
	files, tasks := map[string]bool{}, map[any]bool{}
	for _, got := range s.to("/ingest") {
		if strings.Contains(got.raw, "hunter2") {
			t.Error(got.raw)
		}
		files[got.report.Exception.File], tasks[got.report.Context["task"]] = true, true
	}
	for file := range files {
		if !regexp.MustCompile(`^/app/task no-such-program [0-9a-f]{8}$`).MatchString(file) {
			t.Error(file)
		}
	}
	for task := range tasks {
		if !files["/app/task "+fmt.Sprint(task)] {
			t.Errorf("the task is %v and the files are %v", task, files)
		}
	}
	if len(files) != 2 || len(tasks) != 2 {
		t.Errorf("%v %v", files, tasks)
	}
}

// credentialsOf is a value of the application's own, under a name the framework
// uses too.
type credentialsOf struct{ User, Password string }

func (c credentialsOf) LogValue() slog.Value {
	return slog.GroupValue(slog.String("user", c.User), slog.String("password", c.Password))
}

func TestATaskOfTheApplicationsOwnIsReadAsAnyField(t *testing.T) {
	s := newServer(t, nil)
	client, r := newApp(t, s, "MONITOR_LOGS_ENABLED", "true", "MONITOR_DEDUPE_SECONDS", "0")
	r.kicked.Store(true)
	ctx := log.With(client.Context(), "task", credentialsOf{"jean", "hunter2"})
	client.logger.WarnContext(ctx, "a line")
	laravel.Report(ctx, errors.New("failed"))
	r.drain(context.Background(), time.Second)
	line := s.to("/logs")[0].logs[0].Context
	if line["task.user"] != "jean" || line["task.password"] != scrubbed {
		t.Error(line)
	}
	if got := s.to("/ingest")[0]; strings.Contains(got.raw, "hunter2") {
		t.Error(got.raw)
	}
}

func TestALongTextWithoutABlankIsCutAtAQuote(t *testing.T) {
	order := `{"order":42,"customer":"jean"},`
	got := contextOf(t, "body", "["+strings.Repeat(order, 100), "dsn", `{"x":"`+strings.Repeat("y", 1500)+`","dsn":"postgres://app:hunter2@db","z":"`+strings.Repeat("z", 1000),
		"names", "["+strings.Repeat(order, 60)+`{"password":"`+strings.Repeat("hunter2", 100))
	if body := got["body"].(string); len(body) != maxAttr || !strings.HasPrefix(body, "["+order) {
		t.Errorf("only %q is left", body)
	}
	if text := fmt.Sprint(got["dsn"]); strings.Contains(text, "hunter2") || got["names"] != scrubbed {
		t.Error(got)
	}
	message := logged(t, func(log *slog.Logger) {
		log.Warn("[" + strings.Repeat("9", maxMessage-200) + `","postgres://app:hunter2@db","card":"4111 1111 1111 1111","` + strings.Repeat("x", 5000))
	})[0].Message
	if !strings.Contains(message, "[redacted:password]@db") || strings.Contains(message, "4111") {
		t.Errorf("...%q", message[max(0, len(message)-200):])
	}
	message = logged(t, func(log *slog.Logger) {
		log.Warn(`{"dsn":"postgres://app:hunter2@db"` + strings.Repeat("x", 2*maxMessage))
	})[0].Message
	if message != `{"dsn":"postgres://app:[redacted:password]@db"`+truncated {
		t.Errorf("%.200q", message)
	}
}

func TestCutJSONInsideJSONIsMasked(t *testing.T) {
	inner := `{"password":"hunter2","x":"` + strings.Repeat("x ", 2000) + `"}`
	once, _ := json.Marshal(map[string]string{"body": inner})
	twice, _ := json.Marshal(map[string]string{"body": string(once)})
	for _, in := range []string{string(once), string(twice), `{"body":"{\"pass\\u0077ord\":\"hunter2`} {
		if got := contextOf(t, "v", in)["v"]; got != scrubbed {
			t.Errorf("%.90s leaves as %.90v", in, got)
		}
	}
}

type body []byte

func TestNamedBytesAreCounted(t *testing.T) {
	got := contextOf(t, "a", body("hunter2"), "b", ed25519.PrivateKey("hunter2"), "c", [7]byte([]byte("hunter2")),
		"in", struct {
			Raw sql.RawBytes
			IP  net.IP
		}{sql.RawBytes("hunter2"), net.IPv4(10, 0, 0, 1)})
	if fmt.Sprint(got) != "map[a:quietguard.body, 7 bytes b:ed25519.PrivateKey, 7 bytes c:[7]byte, 7 bytes in.IP:10.0.0.1 in.Raw:sql.RawBytes, 7 bytes]" {
		t.Error(got)
	}
}

func TestLongNumbersAreCounted(t *testing.T) {
	number, _ := new(big.Int).SetString(strings.Repeat("9", 4000), 10)
	args := []any{"small", big.NewInt(42)}
	for i := range 45 {
		args = append(args, fmt.Sprint("n", i), number)
	}
	got := contextOf(t, args...)
	raw, _ := json.Marshal(got)
	if len(raw) > maxFields || got["small"] != 42.0 || got["n0"] != truncated {
		t.Errorf("%d bytes: %.200s", len(raw), raw)
	}
}

func TestAnErrorThatPanicsIsNamedByItsType(t *testing.T) {
	var none *url.Error
	if got := fmt.Sprint(contextOf(t, "a", 1, "err", none, "b", 2)); got != "map[a:1 b:2 err:*url.Error]" {
		t.Error(got)
	}
}

func TestParametersInsideAParameterAreMasked(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.test/login?redirect=https://api.test/cb?token=opaque1 failed": "https://a.test/login?redirect=https://api.test/cb?token=[scrubbed] failed",
		"https://a.test/x?page=1;api_key=x&n=2":                                  "https://a.test/x?page=1;api_key=[scrubbed]&n=2",
		"https://a.test/x?page=1&amp;api_key=x":                                  "https://a.test/x?page=1&amp;api_key=[scrubbed]",
		"https://a.test/x?token=a?b=c;d&n=2":                                     "https://a.test/x?token=[scrubbed]&n=2",
	} {
		if got := logged(t, func(log *slog.Logger) { log.Warn(in) })[0].Message; got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}
