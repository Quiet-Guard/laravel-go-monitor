package quietguard

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"go.laravel.com/console"
)

// testCommand sends one exception and says what the server answered. The list
// of environments doesn't stop it, since checking the connection from a
// developer's machine is what it is for.
type testCommand struct{ r *reporter }

func (*testCommand) Name() string { return "monitor:test" }

func (*testCommand) Description() string {
	return "Send a test exception to Quiet Guard and show whether it arrived"
}

func (t *testCommand) Run(ctx context.Context, c *console.Console) error {
	r := t.r
	// An exit status rather than an error, which the framework would report.
	failed := func(message string) error {
		c.Error(message)

		return console.Exit(1)
	}

	switch {
	case !r.enabled:
		return failed("Quiet Guard is disabled (MONITOR_ENABLED). Nothing sent.")
	case r.bearer == nil:
		return failed("MONITOR_KEY is empty: copy the project's sending key from the dashboard into your .env.")
	case r.url == "":
		return failed("MONITOR_URL isn't an address such as https://monitor.example.com. Nothing is sent.")
	case !r.listed():
		c.Warnf("This environment (%s) isn't in MONITOR_ENVIRONMENTS (%s): its real errors aren't reported. Sending the test anyway.",
			r.environment, strings.Join(r.environments, ", "))
	}

	body, err := json.Marshal(report{
		Exception: exception{
			Class:   "quietguard.TestException",
			Message: "Quiet Guard test exception, sent by monitor:test. If you can read this in the dashboard, reporting works.",
			File:    "/app/command monitor:test",
		},
		Context: r.context(time.Now()),
	})
	if err != nil {
		return failed(err.Error())
	}
	a := r.post(ctx, r.exceptions.path, body)
	if !a.ok() {
		return failed("The test exception was not accepted. " + a.problem())
	}

	var answered struct {
		Stored bool `json:"stored"`
	}
	if err := json.Unmarshal(a.body, &answered); err != nil {
		return failed("The test exception was not accepted: the answer isn't Quiet Guard's. Check MONITOR_URL.")
	}
	if !answered.Stored {
		return failed("The server received the test exception but did not keep it: this month's exception quota is used up.")
	}
	c.Success("Test exception accepted. It appears in the project's Issues tab, and alerts like a real one.")

	return nil
}
