package quietguard

import (
	"context"
	"encoding/json"
	"path"
	"regexp"
	"runtime/debug"
	"strings"

	"go.laravel.com/console"
)

// dependenciesCommand sends the modules of the running binary, which Quiet
// Guard compares with the published security advisories. Like the command of
// the PHP package, it sends from any environment: running it is the decision.
type dependenciesCommand struct{ r *reporter }

func (*dependenciesCommand) Name() string { return "monitor:dependencies" }

func (*dependenciesCommand) Description() string {
	return "Send the modules of this binary to Quiet Guard to look for known vulnerabilities"
}

func (d *dependenciesCommand) Run(ctx context.Context, c *console.Console) error {
	r := d.r
	failed := func(message string) error {
		c.Error(message)

		return console.Exit(1)
	}

	switch {
	case !r.enabled:
		// Not a failure: a deployment script runs it everywhere.
		c.Warn("Quiet Guard is disabled (MONITOR_ENABLED). Nothing sent.")

		return nil
	case r.bearer == nil:
		return failed("MONITOR_KEY is empty: copy the project's sending key from the dashboard into your .env.")
	case r.url == "":
		return failed("MONITOR_URL isn't an address such as https://monitor.example.com. Nothing is sent.")
	}
	// A pattern that can't be read would let out the modules it is meant to keep.
	for _, pattern := range r.private {
		// It isn't shown: an address copied whole may hold a token.
		if !readable(pattern) {
			return failed("Nothing sent: MONITOR_PRIVATE_MODULES or GOPRIVATE holds a pattern that can't be read. Write module paths separated by commas, such as github.com/acme,*.corp.example.com.")
		}
	}

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return failed("This binary doesn't name its modules. Nothing sent.")
	}
	modules, kept := inventory(info, r.private)
	if len(modules) == 0 {
		c.Warn("No module to send.")

		return nil
	}

	body, err := json.Marshal(map[string]any{"ecosystem": "Go", "packages": modules})
	if err != nil {
		return failed(err.Error())
	}
	if a := r.post(ctx, "/dependencies", body); !a.ok() {
		return failed("The modules were not accepted. " + a.problem())
	}
	c.Successf("Reported %d modules to Quiet Guard. Private modules left out: %d.", len(modules), kept)

	return nil
}

type module struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var goRelease = regexp.MustCompile(`^go(\d+\.\d+(?:\.\d+)?)(?:[ -]|$)`)

// inventory returns the standard library and the published modules of a binary,
// without the ones that private names, and how many those are.
func inventory(info *debug.BuildInfo, private []string) (modules []module, kept int) {
	// A development version of Go, or a release candidate, has no advisory.
	if release := goRelease.FindStringSubmatch(info.GoVersion); release != nil {
		modules = append(modules, module{"stdlib", release[1]})
	}
	for _, m := range info.Deps {
		// What is compiled is the replacement.
		used := m
		for used.Replace != nil {
			used = used.Replace
		}
		if matches(private, m.Path) || matches(private, used.Path) {
			kept++

			continue
		}
		// A directory of this machine or of the workspace has no version, and a
		// published path starts with a domain.
		domain, _, _ := strings.Cut(used.Path, "/")
		if strings.HasPrefix(used.Version, "v") && strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") {
			modules = append(modules, module{used.Path, used.Version})
		}
	}

	return modules, kept
}

// patternPart is one part of a pattern: what a module path may hold, and the
// signs of path.Match.
var patternPart = regexp.MustCompile(`^[A-Za-z0-9._~*?\[\]^\\-]*[A-Za-z0-9_~*?\[\]^\\-]$`)

// readable reports whether a pattern can name a module at all. One that can't,
// such as github.com/acme/... or git@github.com:acme/shop, would keep nothing.
func readable(pattern string) bool {
	for _, part := range strings.Split(pattern, "/") {
		if _, err := path.Match(part, ""); err != nil || !patternPart.MatchString(part) || strings.Contains(part, "...") {
			return false
		}
	}

	return true
}

// matches reports whether one of the patterns names name or what it is under,
// as GOPRIVATE does. The case doesn't count, since a name kept by mistake costs
// less than one sent by mistake.
func matches(patterns []string, name string) bool {
	parts := strings.Split(strings.ToLower(name), "/")
	for _, pattern := range patterns {
		n := strings.Count(pattern, "/") + 1
		if n > len(parts) {
			continue
		}
		if ok, _ := path.Match(strings.ToLower(pattern), strings.Join(parts[:n], "/")); ok {
			return true
		}
	}

	return false
}
