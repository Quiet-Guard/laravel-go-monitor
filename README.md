# Quiet Guard for Laravel Go

Reports the errors, logs, heartbeats, and vulnerable modules of a [Laravel for Go](https://go.laravel.com) application to
[Quiet Guard](https://quietguard.dev), or to a Quiet Guard server of your own.

Laravel for Go is in beta. This package is built and tested against `go.laravel.com` v0.7.0, and needs
Go 1.27 or later. It has no other dependency.

## Installation

```shell
go get github.com/Quiet-Guard/laravel-go-monitor
```

List the package in `bootstrap/app.go`:

```go
import quietguard "github.com/Quiet-Guard/laravel-go-monitor"

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{quietguard.New()},
		// ...
	}
}
```

Copy the project's sending key from the dashboard into the environment of the application:

```ini
MONITOR_KEY=lm_...
```

Then check the connection:

```shell
laravel monitor:test
```

The command sends one test exception and prints what the server answered. It exits with a non-zero
status when the exception was not accepted. It sends even when the current environment is not in
`MONITOR_ENVIRONMENTS`, and says so.

## Settings

| Variable | Default | |
| --- | --- | --- |
| `MONITOR_KEY` | none | The project's sending key. Without it, nothing is sent. |
| `MONITOR_URL` | `https://quietguard.dev` | The server. A value that is not an `http` or `https` address turns the package off, rather than sending your errors to the hosted service. |
| `MONITOR_ENABLED` | `true` | Set to `false` to turn the package off. |
| `MONITOR_ENVIRONMENTS` | `production,staging` | The values of `APP_ENV` in which errors are reported. Left blank, it takes its default: to report nothing, set `MONITOR_ENABLED=false`. |
| `MONITOR_RELEASE` | none | The version you deployed, such as a commit. |
| `MONITOR_TIMEOUT` | `3` | Seconds to wait for the server, from 1 to 10. |
| `MONITOR_DEDUPE_SECONDS` | `60` | The same error is sent once per window. `0` sends every one. |
| `MONITOR_LOGS_ENABLED` | `false` | Also send log lines. |
| `MONITOR_LOG_LEVEL` | `warning` | The lowest level sent: `debug`, `info`, `warning`, or `error`. |
| `MONITOR_PRIVATE_MODULES` | none | The modules that `monitor:dependencies` never sends, in the form of `GOPRIVATE`, separated by commas. |

A value that can't be read takes its default. No setting of this package can stop your application from
starting. When the package is off, nothing is sent and nothing is kept in memory.

## What is reported

**Errors.** Every error that Laravel itself reports: a 5xx response, a panic, `laravel.Report` and
`r.Report`, a queued job that failed for good, a scheduled task, a command, and background work. An error that
your `Errors.Ignore` leaves out is not sent. A job that will be retried is not reported until its last attempt fails.

Each report holds the Go type of the error, its message, the file and line, the frames of a panic, the
environment, the release, the time, and the method and route pattern (`/orders/{order}`) or the name of the job,
task, or command. The type is the one of the cause: `fmt.Errorf("...: %w", err)` is reported as `err`.

**Logs**, when `MONITOR_LOGS_ENABLED` is on. Lines written with `slog` through the application's logger, whatever
`LOG_LEVEL` is. The errors above are not sent a second time as log lines, and Laravel's own line about each request, which holds
its real path, is never sent. A line keeps at most 50 fields, 1 KB of each, and is read up to 8 KB of fields in all. A longer text is cut
before the word that doesn't fit, so that no half of a secret is left, and bytes are sent as their length.

**Heartbeats.** Call `quietguard.Heartbeat` last in a scheduled task, so that Quiet Guard alerts you when the task
stops running:

```go
s.Call("nightly-report", func(ctx context.Context) error {
	if err := buildReport(ctx); err != nil {
		return err
	}
	_ = quietguard.Heartbeat(ctx, "nightly-report")

	return nil
}).Daily()
```

`Heartbeat` waits for the answer, at most `MONITOR_TIMEOUT` seconds. If you return its error instead of ignoring it, the
task is marked as failed when Quiet Guard can't be reached.

## Vulnerable modules

Run this command at each deployment, with the binary that you deploy:

```shell
laravel monitor:dependencies
```

It sends the name and version of each module compiled in the binary, and the version of Go. Quiet Guard compares them every day with the
advisories of [OSV.dev](https://osv.dev), which gathers the Go vulnerability database and GitHub's, and alerts you when one
matches. The list comes from the binary itself, so there is no `go.sum` to deploy, and `-trimpath` or `-ldflags='-s -w'` don't remove it. The
command runs in any environment, and exits with a non-zero status when the list was not accepted.

**Private modules.** Quiet Guard gives the names and versions it receives to OSV.dev, a service run by Google. Name the modules that must stay
inside:

```ini
MONITOR_PRIVATE_MODULES=github.com/acme,*.corp.example.com
```

The patterns are those of `GOPRIVATE`: each one covers what is under it, and `*` stands for one part of the path. The case doesn't
count. The value of `GOPRIVATE` is read too when the environment of the application holds it, which is rarely so on a server. A module is
left out before the request is built, and the command says how many were. When a pattern can't be read, nothing is sent.

Never sent: your application's own module, and a module replaced by a directory. A module replaced by another one is sent under the name
of the other one, unless either of them is private.

## What never leaves your server

- The names and versions of the modules that `MONITOR_PRIVATE_MODULES` or `GOPRIVATE` names.
- The full address, the query, the headers, the body, the user, and the IP address of a request.
- Values with the shape of a secret or of personal data: private keys, JWT, Stripe, AWS, GitHub, GitLab and Slack
  tokens, Laravel application keys, Quiet Guard keys, passwords in addresses, e-mail addresses, IBAN, French social
  security numbers, card numbers, and French phone numbers. They are replaced by `[redacted:email]` and the like in messages and
  log values, before anything is queued.
- Log fields, parameters of addresses, and options of command lines (`--password=x`, `--token x`) found in a text, whose name says that
  they are sensitive, such as `password` or `api_key`: their value becomes `[scrubbed]`, also in an address written inside another one.
  The text of a log field is read for such names too, as JSON, a form, a header, or `password: x`, and JSON that can't be read but names
  such a field is replaced whole. The message of an error or of a line isn't: `password: x` in it is sent.
- The parts of the path of an `http` or `https` address that hold a token of 40 characters or more, such as the one of a reset link.
- The arguments of a scheduled command or program. Laravel names a task after its command line, so a name of several words is sent as
  its first word and a hash, such as `curl 9f2c41ab`. Give the task a name of one word to keep it readable: `.Name("backup")`.
  One message of Laravel still holds the whole name: the error about a task that is badly configured, such as an impossible time.
- The path of the application and of your home directory. Files are sent as `/app/handlers/orders.go`, and those of dependencies as
  `/vendor/go.laravel.com/web/web.go`.

Any other text that your code puts in an error message or a log line is sent as it is.

A text too long to be sent loses the word that the cut falls in, so that half a token never leaves. A long text with neither a blank
nor a double quote, such as base64, loses everything.

## What it costs your application

- A request never waits for Quiet Guard. Reports wait in memory, at most 100 errors and 1,000 log lines, and leave from another
  goroutine. Beyond that they are dropped without being read, and a line in your log says how many, every five minutes at most.
- A server or a worker sends what is left when it stops, within 5 seconds plus one `MONITOR_TIMEOUT`, and its own shutdown timeout.
- A command that ends at once sends before it returns, and waits 2.5 seconds at most in total, whatever the number of errors.
- Log lines leave together, up to 100 at a time, and a smaller group at most every 5 seconds. The server takes 300 requests a minute
  for a key.
- When the server refuses the key or the plan (401, 402, 403), the package pauses for 5 minutes. It honours `Retry-After` on a 429,
  up to 5 minutes, and pauses for 30 seconds when the server can't be reached. The same answer is written once in five minutes at most in your log.

## Known limits

- An advisory says that a module in your binary holds a flaw, not that your code calls it. `govulncheck` answers that second question.
- A development version of Go or a release candidate is not compared.
- Repeats of an error are counted and sent with the next report of the same error. Those still held back when the process stops
  are lost, and so is what is still queued during a pause.
- In a command that ends at once, a log line written without the command's context, such as with `slog.Warn` instead of
  `slog.WarnContext`, may be lost when nothing else is sent after it.
- The line reported for a failed job, task, or command is where its function is declared, unless it panicked: Go errors carry no stack,
  and this is what Laravel records.
- Failures that Laravel logs without reporting are not errors here: a scheduled command or program that exits with a non-zero status,
  a listener of a framework event, the `Failed` hook of a job. They are sent as log lines when logs are on. An application that fails to
  start is not seen at all.
- If `Options.LogHandler` drops the lines of the framework, its errors are still reported, but under the name of their route or command
  instead of their file and line.
- Laravel writes its own warning for each attempt of a job that will be retried. With logs on, those lines are sent.

## Tests

```shell
go vet ./... && go test -race ./...
```

`testdata/redact.json` holds the masking cases of the PHP SDK with the answers of the PHP SDK, so both mask the same way.

## License

MIT. See [LICENSE](LICENSE).
