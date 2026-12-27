# Mini IDS — Log-Based Intrusion Detection Prototype

A C++ educational security project that analyzes stored log entries and reports repeated failed logins and suspicious text patterns. It demonstrates trie-based string matching, queue processing and per-IP event counting.

## How it works

1. Loads the lines from `logs.txt` into a queue.
2. Extracts the IP field in `IP=<address>` format from each entry.
3. Tracks lines containing `Failed login` per IP. An alert is emitted on the third and subsequent failed attempts.
4. Compares individual log lines against configured suspicious SQL and command string patterns using a trie.
5. Displays alerts in the terminal.

## Build and run

```bash
g++ -std=c++17 -Wall -Wextra main.cpp -o mini_ids
./mini_ids
```

Use a C++ compiler and run from a directory containing `logs.txt`. On Windows, run `mini_ids.exe`. For testing, use a fictional log sample with documentation-reserved IP addresses, for example:

```text
event IP=192.0.2.10 Failed login
event IP=192.0.2.10 Failed login
event IP=192.0.2.10 Failed login
```

Expected: a brute-force alert for `192.0.2.10` after the third entry.

## Files

- `main.cpp`: trie implementation, queue processing and detection logic.
- `logs.txt`: sample input.
- `CCC REPORT.pdf`: academic project report.

## Verification and limitations

The detector supports the default `logs.txt` or a log file supplied as a command-line argument (for example, `./mini_ids sample.txt`). It processes bounded batches and uses safe byte indexing for non-ASCII text. Missing IP fields are not combined into a fictitious brute-force source.

Run the isolated synthetic-log tests (Python 3 and G++):

```bash
python tests/test_cli.py -v
```

The tests compile C++17 with warnings treated as errors and check per-IP thresholds, missing IP fields, known patterns in non-ASCII log text, batch boundaries and file/argument errors. This is **offline stored-log analysis**, not live packet capture, a SIEM, or a production-grade detector. Pattern matching remains case-sensitive and limited to configured strings. The per-IP threshold covers the whole file; there is no timed alert deduplication or full parser.
