# Network Guardian

Network Guardian is a local network visibility and security analysis project. It combines passive packet monitoring, behavioral detection, vulnerability enrichment, and two dashboard modes on top of the same backend data model.

The primary goal of this project is to add a reusable network-monitoring and security-response capability to OpenClaw. It is structured so it can run as a standalone Python application, but it is also intended to be consumed as an OpenClaw skill and integration layer for monitoring, endpoint actions, and dashboard-driven security workflows.

## Quick review

Network Guardian is a portfolio prototype for local network monitoring and
approval-based endpoint orchestration. Detection is heuristic; service-to-CVE
matches are investigation leads and do not prove that a host is vulnerable.
Router integrations depend on device firmware and need hardware validation.

**Try the dashboard without packet-capture privileges:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python gui_main.py
```

Open http://127.0.0.1:8080. A fresh checkout uses the clearly labeled synthetic
fixture in `mock_data/security_snapshot.json` when no live snapshot exists.
Loading the dashboard does not require capturing traffic. The Refresh control
starts an active discovery/capture cycle; use it only on an authorized network.
No router credentials or endpoint token are needed to inspect the sample UI.

**Run the checks:**

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m ruff check .
python -m build
```

The GitHub Actions workflow runs tests, focused correctness linting, and package
builds on Python 3.11 and 3.12. Integration tests use mocked endpoints and temporary
storage; passing tests does not establish real-router or production validation.

### Architecture at a glance

```mermaid
flowchart TD
    Packets["Scapy packet metadata"] --> Tracker["Device tracker"]
    Tracker --> Detection["Behavioral rules"]
    NVD["NVD enrichment and cache"] --> Detection
    Detection --> Persistence["SQLite alerts and jobs"]
    Persistence --> Adapter["Backend and OpenClaw adapters"]
    Adapter --> UI["Flask and PySide6 dashboards"]
    Adapter --> Approval["Operator approval"]
    Approval --> Agent["Authenticated endpoint agent"]
```

The newer monitoring entrypoint persists alerts to SQLite. Dashboard snapshots
use JSON via the scan service, so these paths should be evaluated separately.
Core analysis, the OpenClaw orchestration layer, and the UI are separate modules;
`integration/` contains adapters, while `integrations/` contains external data clients.

### Execution boundaries

- Keep the dashboard on loopback. It is a local administrative UI without user
  login and must not be exposed directly to untrusted networks.
- Endpoint execution requires a bearer token or a signed, expiring JWT.
  Use HTTPS or a trusted encrypted tunnel between hosts; HTTP does not encrypt tokens.
- Destructive jobs and process termination are disabled by default. To enable
  file actions, explicitly set `NETWORK_GUARDIAN_AGENT_ENABLE_DESTRUCTIVE_JOBS=true`
  and `NETWORK_GUARDIAN_AGENT_ALLOWED_FILE_ROOTS` to authorized directories
  (separated by the platform path separator). Process termination additionally
  requires `NETWORK_GUARDIAN_AGENT_ALLOW_PROCESS_TERMINATION=true`.
- Web jobs remain pending until a trusted operator approves them through the
  OpenClaw adapter. The web dashboard does not itself grant approval.
- Local configuration, captures, caches, databases, and job histories are excluded
  from Git and the Docker build context.

For an optional dashboard container, run `docker build -t network-guardian .`
from this directory, then `docker run --rm -p 127.0.0.1:8080:8080 network-guardian`.
The default container runs as an unprivileged user; live capture requires separate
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
NETWORK_GUARDIAN_AGENT_TOKEN=dev-token python -m agent.main
```

For the optional Qt desktop UI, install `requirements-desktop.txt`, then run
`python -m gui.app`. Python 3.11 or newer is required.

## Further reading

- [Deployment, configuration, and integration guide](docs/deployment-guide.md)
- [OpenClaw architecture and interview walkthrough](docs/openclaw-architecture-study-guide.md)
- [OpenClaw skill contract](SKILL.md)
