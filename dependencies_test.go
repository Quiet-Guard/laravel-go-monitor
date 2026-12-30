package quietguard

import (
	"encoding/json"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// sentModules runs the command on this test binary, which holds real modules.
func sentModules(t *testing.T, vars ...string) (raw string, sent map[string]string, output string) {
	t.Helper()
	s := newServer(t, nil)
	client, _ := newApp(t, s, vars...)
	result := client.Command("monitor:dependencies")
	result.AssertSuccessful()
	got := s.to("/dependencies")
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	var body struct {
		Ecosystem string
		Packages  []module
	}
	if err := json.Unmarshal([]byte(got[0].raw), &body); err != nil {
		t.Fatal(err)
	}
	if body.Ecosystem != "Go" || got[0].bearer != "Bearer "+testKey {
		t.Errorf("ecosystem %q, bearer %q", body.Ecosystem, got[0].bearer)
	}
	sent = map[string]string{}
	for _, m := range body.Packages {
		sent[m.Name] = m.Version
	}

	return got[0].raw, sent, strings.Join(strings.Fields(result.Stdout+result.Stderr), " ")
}

func TestTheModulesOfTheBinaryAreSent(t *testing.T) {
	raw, sent, _ := sentModules(t)
	info, _ := debug.ReadBuildInfo()
	if "go"+sent["stdlib"] != info.GoVersion {
		t.Errorf("stdlib %q, built with %s", sent["stdlib"], info.GoVersion)
	}
	if sent["go.laravel.com"] != "v0.7.0" || len(sent) < 20 {
		t.Errorf("sent %v", sent)
	}
	assertNothingOfThisMachine(t, raw)
}

func TestAPrivateModuleNeverLeavesTheApplication(t *testing.T) {
	for _, c := range []struct {
		variable, patterns string
		private, public    string
	}{
		{"MONITOR_PRIVATE_MODULES", "github.com/redis", "github.com/redis/", "github.com/rs/cors"},
		{"MONITOR_PRIVATE_MODULES", "github.com/redis/*, *.opentelemetry.io", "opentelemetry.io", "github.com/rs/cors"},
		{"MONITOR_PRIVATE_MODULES", "https://github.com/Redis/go-redis.git/", "github.com/redis/", "github.com/rs/cors"},
		{"MONITOR_PRIVATE_MODULES", "\"github.com/redis\"", "github.com/redis/", "github.com/rs/cors"},
		{"GOPRIVATE", "github.com/redis/*", "github.com/redis/", "github.com/rs/cors"},
	} {
		t.Run(c.variable+"="+c.patterns, func(t *testing.T) {
			before, _, _ := sentModules(t)
			if !strings.Contains(before, c.private) {
				t.Fatalf("%s isn't in this binary: the test proves nothing", c.private)
			}
			raw, sent, output := sentModules(t, c.variable, c.patterns)
			if strings.Contains(raw, c.private) {
				t.Errorf("%s left the application: %s", c.private, raw)
			}
			if sent[c.public] == "" {
				t.Errorf("%s was kept too", c.public)
			}
			if strings.HasSuffix(output, "left out: 0.") {
				t.Errorf("says %q", output)
			}
		})
	}
}

func TestInventory(t *testing.T) {
	modules, kept := inventory(&debug.BuildInfo{
		GoVersion: "go1.27.5 X:nocoverageredesign",
		Main:      debug.Module{Path: "github.com/acme/shop", Version: "v1.0.0"},
		Deps: []*debug.Module{
			{Path: "golang.org/x/net", Version: "v0.17.0"},
			{Path: "example.com/old", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.0.1"}},
			{Path: "example.com/local", Version: "v1.0.0", Replace: &debug.Module{Path: "../local"}},
			{Path: "example.com/workspace", Version: "(devel)"},
			{Path: "shared", Version: "v0.0.0"},
			{Path: "github.com/acme/secret", Version: "v1.0.0"},
			{Path: "github.com/Acme/shouted", Version: "v1.0.0"},
			// Private on one side of the replacement only.
			{Path: "github.com/acme/patched", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/public", Version: "v1.0.0"}},
			{Path: "example.com/public", Version: "v1.0.0", Replace: &debug.Module{Path: "github.com/acme/public", Version: "v1.0.0"}},
			{Path: "github.com/acme-tools/open", Version: "v1.0.0"},
		},
	}, []string{"github.com/acme"})

	want := []module{{"stdlib", "1.27.5"}, {"golang.org/x/net", "v0.17.0"}, {"example.com/fork", "v1.0.1"}, {"github.com/acme-tools/open", "v1.0.0"}}
	if !slices.Equal(modules, want) || kept != 4 {
		t.Errorf("got %v and %d private", modules, kept)
	}

	for _, version := range []string{"devel go1.28-abc", "go1.28rc1", ""} {
		if modules, _ := inventory(&debug.BuildInfo{GoVersion: version}, nil); len(modules) != 0 {
			t.Errorf("%q gives %v", version, modules)
		}
	}
}

func TestThePatternOfARepositoryNamesItsModuleWithAndWithoutGit(t *testing.T) {
	for _, variable := range []string{"MONITOR_PRIVATE_MODULES", "GOPRIVATE"} {
		_, r := newApp(t, newServer(t, nil), variable, "https://git.corp.example/shop.git, /")
		for name, want := range map[string]bool{
			"git.corp.example/shop.git":         true,
			"git.corp.example/shop.git/billing": true,
			"git.corp.example/shop/v2":          true,
			"git.corp.example/other":            false,
		} {
			if matches(r.private, name) != want {
				t.Errorf("%s: %v matches %s: %v", variable, r.private, name, !want)
			}
		}
	}
}

func TestTheDependenciesCommandSaysWhatWentWrong(t *testing.T) {
	for _, c := range []struct {
		vars   []string
		answer http.HandlerFunc
		exit   int
		says   string
		calls  int
	}{
		{[]string{"MONITOR_ENVIRONMENTS", "production"}, nil, 0, "Private modules left out: 0.", 1},
		{[]string{"MONITOR_ENABLED", "off"}, nil, 0, "disabled", 0},
		{[]string{"MONITOR_KEY", ""}, nil, 1, "MONITOR_KEY is empty", 0},
		{[]string{"MONITOR_URL", "nowhere"}, nil, 1, "MONITOR_URL", 0},
		{nil, status(401), 1, "refused (401)", 1},
		{nil, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(402)
			_, _ = io.WriteString(w, `{"message":"Ingestion is suspended."}`)
		}, 1, "answered 402. Ingestion is suspended.", 1},
	} {
		s := newServer(t, c.answer)
		client, _ := newApp(t, s, c.vars...)
		result := client.Command("monitor:dependencies")
		result.AssertExitCode(c.exit)
		if output := strings.Join(strings.Fields(result.Stdout+result.Stderr), " "); !strings.Contains(output, c.says) || strings.Contains(output, testKey) {
			t.Errorf("%v says %q, want %q", c.vars, output, c.says)
		}
		if n := len(s.to("/dependencies")); n != c.calls {
			t.Errorf("%v sent %d requests", c.vars, n)
		}
	}
}

func TestAPatternThatKeepsNothingSendsNothingAndIsNotShown(t *testing.T) {
	for _, pattern := range []string{
		"github.com/[acme", "github.com/[a/b]", "github.com/acme/...", "github.com/acme...", "github.com/a...b/shop",
		"github.com/acme github.com/other", "github.com//acme", "github.com/acme;github.com/other", "github.com/acme/shop@v1.2.0",
		"git@github.com:acme/shop", "https://s3cr3t@github.com/acme", "https://ci:s3cr3t@github.com/acme", "github.com/\"acme\"",
	} {
		s := newServer(t, nil)
		client, _ := newApp(t, s, "MONITOR_PRIVATE_MODULES", pattern)
		result := client.Command("monitor:dependencies")
		result.AssertExitCode(1)
		if output := result.Stdout + result.Stderr; !strings.Contains(output, "Nothing sent") || strings.Contains(output, "s3cr3t") {
			t.Errorf("%s says %q", pattern, output)
		}
		if n := len(s.to("/dependencies")); n != 0 {
			t.Errorf("%s sent %d requests", pattern, n)
		}
	}
}
