![file-integrity-monitor, by Hosam Dyab](docs/banner.webp)

# file-integrity-monitor

[![CI](https://github.com/HosamDyab/file-integrity-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/file-integrity-monitor/actions/workflows/ci.yml)

Detects changed, added, moved and deleted files on a server by comparing them with a signed baseline. The same idea as Tripwire or AIDE, small enough to read in one sitting. No dependencies.

![file-integrity-monitor in use](docs/screenshot.webp)

## Install and run

```bash
pip install git+https://github.com/HosamDyab/file-integrity-monitor
export FIM_KEY="$(openssl rand -hex 32)"     # store it outside the server
file-integrity-monitor init /etc --baseline /root/etc.json --exclude "*.log"
file-integrity-monitor check --baseline /root/etc.json
```

```text
ADDED     new  2 bytes, -rw-r--r--
MODIFIED  app.conf  2 -> 4 bytes
METADATA  run.sh  mode -rw-r--r-- -> -rwxrwxrwx
3 change(s) in 3 files
```

## How it works

```mermaid
sequenceDiagram
    participant A as Administrator
    participant F as file-integrity-monitor
    participant B as Baseline
    A->>F: init /etc
    F->>B: SHA-256, mode, owner + HMAC
    Note over A,B: time passes
    A->>F: check
    F->>B: verify HMAC
    alt signature invalid
        F-->>A: exit 3, baseline was changed
    else signature valid
        F-->>A: exit 0 or list of changes
    end
```

## Design

- **Content is hashed on every check.** Size and timestamp are easy to restore after a change, so they are not trusted as a shortcut.
- **The baseline is signed with an HMAC.** Someone who replaces a file could otherwise update the baseline too.
- **Symbolic links are recorded, not followed**, which makes a swapped link visible.
- **Moves are recognised** by content, so a renamed file is one event and not two.

| Exit code | Meaning |
|---|---|
| 0 | No changes |
| 1 | Changes found |
| 2 | Usage or read error |
| 3 | Baseline damaged or modified |

This makes it easy to call from cron and to alert on a code other than 0.

## Limits

It compares states and does not watch in real time: a file that is changed and restored between two checks goes unnoticed. An attacker with root access who can also read the key can sign a new baseline, so keep the key and a copy of the baseline on another machine.

## Tests

![Test run of file-integrity-monitor, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

MIT, see [LICENSE](LICENSE).
