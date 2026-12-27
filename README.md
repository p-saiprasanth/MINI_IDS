# Mini IDS

A C++ intrusion-detection prototype that analyzes stored log files to identify repeated failed login attempts and suspicious text patterns.

## Features

- Trie-based matching for configured SQL injection and suspicious command patterns.
- Per-IP failed-login tracking and brute-force alerts.
- Bounded queue-based log processing.
- Command-line support for custom input files.

## Tech Stack

C++17 · Trie · Queue · File I/O

## Getting Started

```bash
g++ -std=c++17 -Wall -Wextra main.cpp -o mini_ids
./mini_ids logs.txt
```

The default input is `logs.txt`; Windows users can run `mini_ids.exe`.

## Example

```text
event IP=192.0.2.10 Failed login
event IP=192.0.2.10 Failed login
event IP=192.0.2.10 Failed login
```

The third failed login triggers a brute-force alert for the sample address.

## Testing

```bash
python tests/test_cli.py -v
```

Regression tests passed for per-IP thresholds, missing IP fields, matching, non-ASCII input and file errors. This is offline log analysis, not live network monitoring or a production IDS.
