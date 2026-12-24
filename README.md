# Secret Scanner

A small tool written in Rust that scans a file or folder for potential hardcoded secrets.

It reports the file, line number, and type of secret. It never prints the secret value.

## Features

- Scans one file or a whole folder
- Searches folders recursively
- Skips .git, target, .idea, and node_modules
- Detects common secret names such as API keys, passwords, tokens, and private keys
- Ignores empty and placeholder values
- Runs locally, with no data sent anywhere
- Returns clear exit codes for scripts and CI

## Usage

Scan the current folder:

    cargo run -- .

Scan another folder:

    cargo run -- "C:\path\to\your\project"

Scan one file:

    cargo run -- "C:\path\to\config.env"

## Example output

    src\config.rs:12: api_key found

    Scan complete. 1 potential secret(s) found.

## Exit codes

- 0 means no potential secrets were found
- 1 means potential secrets were found
- 2 means the path or command was not valid

## Tests

    cargo test

## Roadmap

- More secret patterns, including GitHub, AWS, and Stripe keys
- Severity levels for each finding
- An ignore file for known safe paths
- JSON report export
- A desktop app interface

## Note

This tool helps find potential secrets early. It does not replace a full security review.
