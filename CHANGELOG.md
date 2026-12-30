# Changelog

## v0.2.0 (unreleased)

- Adds `monitor:dependencies`, which sends the modules of the binary to look for known vulnerabilities. The Quiet Guard
  server must be up to date first: an older one takes the modules for Composer packages.
- Adds `MONITOR_PRIVATE_MODULES`, the modules that this command never sends. It reads `GOPRIVATE` too.

## v0.1.2

- Masks a cookie header to its end in a log field when the name of a cookie holds brackets.
- Masks the whole value of an option that holds a quote when nothing quotes the command line.
- Masks a number that follows a secret option in a field that lists arguments.

## v0.1.1

- Masks the secret options of a command line in a message, such as `--password=x`, and in a field that lists its arguments.
- Masks what the text of a log field gives to a secret name, such as `password: x`.
- Masks a card number of 14 to 16 digits logged as a number.
- Masks the secret parameters of an address encoded inside another one, and the long tokens in the path of an `https` address, such as a reset link.

## v0.1.0

- First version: exceptions, logs, heartbeats, and the `monitor:test` command for Laravel for Go.
