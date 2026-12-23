# Network Guardian

Network Guardian helps you review devices, traffic patterns, and alerts on a local
network. Run it as a standalone Python application or connect it to OpenClaw
to review recommendations and approve endpoint jobs. The Flask dashboard and
optional Qt desktop app share the same inventory model.

This portfolio prototype uses heuristic detection. A match between a service
and a CVE is a lead for investigation. Confirm the installed software version
and configuration before drawing conclusions. Router integrations depend on
firmware and need hardware validation.

## Try the dashboard

Use Python 3.11 or newer. The sample dashboard runs without packet capture
privileges, router credentials, or an endpoint token.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python gui_main.py
```

Open [the local dashboard](http://127.0.0.1:8080). A fresh checkout displays
the labeled [sample snapshot](mock_data/security_snapshot.json) when no live
snapshot exists. **Refresh** starts active discovery and capture. Use it only
on an authorized network.

## Tests and continuous integration

The suite currently includes **428 tests**. Clean local runs on Python 3.11
and 3.12 measured **97.51% statement coverage**. The [workflow](.github/workflows/ci.yml)
runs both Python versions independently and requires **95% aggregate statement
coverage** across the application, including the desktop UI and legacy modules.

To reproduce the full suite, start in the project root with the virtual
environment activated. On **Ubuntu**, install the Qt runtime libraries first.
Even offscreen tests load `libEGL.so.1`, provided by `libegl1`.

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends libegl1 libgl1 libxkbcommon0
```

Run the same checks as CI on Linux or macOS. The offscreen setting applies
only to the test process so the desktop app can still open normally.

```bash
python -m pip install -r requirements-desktop.txt -r requirements-dev.txt
python -m ruff check .
QT_QPA_PLATFORM=offscreen python -m coverage run -m pytest -q
python -m coverage report
python -m build
python -m pip check
```

Component and integration tests use synthetic traffic, simulated endpoints,
temporary SQLite databases, Flask's test client, and offscreen Qt widgets.
They cover concurrent approvals, device address changes, cache expiry, and
dashboard consistency. Live routers, packet capture permissions, and production
load require separate validation.

## How the system works

```mermaid
flowchart TD
    Packets["Packet metadata"] --> Tracker["Device tracker"]
    Tracker --> Detection["Windowed behavioral rules"]
    Detection --> Correlation["Alert correlation"]
    NVD["NVD data and cache"] --> Correlation
    Correlation --> Alerts["SQLite alerts"]
    Scan["Snapshot service"] --> Snapshot["JSON snapshot"]
    Snapshot --> Adapter["Inventory adapter"]
    Adapter --> UI["Flask and Qt dashboards"]
    Adapter --> Operator["OpenClaw operator"]
    Operator --> Jobs["SQLite jobs and results"]
    Jobs --> Approval["Operator approval"]
    Approval --> Agent["Endpoint agent"]
```

The web and desktop apps use the same inventory adapter. It combines the latest
snapshot with router records through `merge_device_inventory`. If no live
snapshot is available, the dashboards label the sample data explicitly.
Monitoring alerts and job results use SQLite. The dashboard reads its device
snapshot from JSON.

### Reading the results

- **Traffic** — The monitor measures bandwidth and DNS activity over rolling
  windows. It groups packets by protocol, addresses, and ports in both
  directions. Distinct sessions that reuse the same tuple within the window
  can appear as one connection.
- **Inventory** — The adapter prefers an explicit device ID, then a MAC
  address, before falling back to an IP. Older IP-only jobs remain in history
  so a reassigned address does not automatically transfer them to a new MAC.
- **Reports** — Observing traffic to a remote service does not establish that
  a local port is open. OpenClaw uses the full set of pending approvals and
  alerts for decisions even when the dashboard shows only a subset.
- **Jobs** — Only one worker can claim a pending, authorized job. Repeated
  approvals of a completed job return its stored result. If a worker stops
  mid-job, verify the outcome on the endpoint before manually retrying.

### Execution boundaries

- Keep the dashboard on loopback. It is a local administrative UI without user
  login and must not be exposed directly to untrusted networks.
- Endpoint execution requires a bearer token or a signed, expiring JWT.
  Use HTTPS or a trusted encrypted tunnel between hosts. HTTP does not encrypt tokens.
- Destructive jobs and process termination are disabled by default. To enable
  file actions, explicitly set `NETWORK_GUARDIAN_AGENT_ENABLE_DESTRUCTIVE_JOBS=true`
  and `NETWORK_GUARDIAN_AGENT_ALLOWED_FILE_ROOTS` to authorized directories
  (separated by the platform path separator). Process termination additionally
  requires `NETWORK_GUARDIAN_AGENT_ALLOW_PROCESS_TERMINATION=true`.
- Web jobs remain pending until a trusted operator approves them through the
  OpenClaw adapter. The web dashboard does not itself grant approval.
- Keep local configuration, captures, caches, databases, and job histories out
  of commits. In a fresh clone, add local paths to `.git/info/exclude` and
  review `git status` before staging changes.

For an optional dashboard container, run `docker build -t network-guardian .`
from this directory, then `docker run --rm -p 127.0.0.1:8080:8080 network-guardian`.
The default container runs as an unprivileged user. Live capture requires separate
platform-specific permissions. The image must be validated with Docker locally.

## Project map

| Path | Responsibility |
| --- | --- |
| `core/`, `detection/` | Packet processing, device state, behavioral rules, jobs |
| `integration/` | Snapshot service and OpenClaw/backend adapters |
| `integrations/` | NVD and threat-intelligence clients |
| `agent/` | Authenticated endpoint API and constrained execution |
| `gui/`, `gui_main.py` | Web UI and optional Qt desktop UI |
| `models/`, `utils/` | Typed data, SQLite persistence, configuration, JSON I/O |
| `tests/` | Detection, security, API, adapter, and storage regression tests |

## Entry points

```bash
python gui_main.py                      # Local web dashboard
python guardian_main.py --once          # Live backend cycle; capture permissions needed
python -m agent.main                    # Requires NETWORK_GUARDIAN_AGENT_TOKEN
```

For the optional Qt desktop UI, follow the [Qt setup steps](#tests-and-continuous-integration)
and run `python -m gui.app`. The backend command `python guardian_main.py --once`
returns exit code 1 if the monitoring cycle raises an exception.

## Further reading

- [Deployment, configuration, and integration guide](docs/deployment-guide.md)
- [OpenClaw integration and approval flow](docs/deployment-guide.md#openclaw-integration)
- [OpenClaw skill contract](SKILL.md)
