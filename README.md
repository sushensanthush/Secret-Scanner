# Secret Scanner

A small tool written in Rust that scans a file or folder for potential hardcoded secrets.

It reports the file, line number, type of secret, and severity. It never prints the secret value.

![Secret Scanner desktop app](docs/images/desktop.png)

## Features

- Scans one file or a whole folder
- Searches folders recursively
- Skips .git, target, .idea, and node_modules
- Detects API keys, passwords, tokens, private keys, GitHub tokens, AWS keys, Stripe keys, Google API keys, Slack tokens, JWTs, bearer tokens, and database connection strings
- Groups findings by severity: high, medium, and low
- Ignores empty and placeholder values
- Prints a clear text report or a JSON report
- Can save the report to a file
- Includes a desktop app with a file and folder picker, severity filters, summary cards, and report export
- Runs locally, with no data sent anywhere
- Returns clear exit codes for scripts and CI

## Desktop app

Open the desktop app:

    cargo run --bin desktop

Choose a file or folder, press Scan Now, then filter the findings by severity.
Reports can be exported as JSON or text. Secret values are never shown.

## Command line usage

Scan the current folder:

    cargo run -- .

Scan another folder:

    cargo run -- "C:\path\to\your\project"

Scan one file:

    cargo run -- "C:\path\to\config.env"

Print a JSON report:

    cargo run -- . --json

Save a JSON report to a file:

    cargo run -- . --json --output report.json

## Example output

    [MEDIUM] src\config.rs:12: api_key found

    Files scanned: 24
    Scan complete. 1 potential secret(s) found.
    Severity: 0 high, 1 medium, 0 low

## Exit codes

- 0 means no potential secrets were found
- 1 means potential secrets were found
- 2 means the path or command was not valid

## Project structure

    secret-scanner-rs/
      Cargo.toml
      README.md
      docs/
        images/
          desktop.png
      src/
        lib.rs
        main.rs
        bin/
          desktop.rs

- src/lib.rs contains the scanner engine: detection, folder scanning, severity levels, and report building.
- src/main.rs contains the command line interface.
- src/bin/desktop.rs contains the desktop app interface.
- The CLI and desktop app reuse the same scanner engine from lib.rs.

## Tests

    cargo test

## Roadmap

- An ignore file for known safe paths
- GitHub Actions check for pull requests

## Note

This tool helps find potential secrets early. It does not replace a full security review.
