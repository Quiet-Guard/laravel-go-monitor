# Changelog

## v0.1.1

- Masks the secret options of a command line in a message, such as `--password=x`, and in a field that lists its arguments.
- Masks what the text of a log field gives to a secret name, such as `password: x`.
- Masks a card number of 14 to 16 digits logged as a number.
- Masks the secret parameters of an address encoded inside another one, and the long tokens in the path of an `https` address, such as a reset link.

## v0.1.0

- First version: exceptions, logs, heartbeats, and the `monitor:test` command for Laravel for Go.
