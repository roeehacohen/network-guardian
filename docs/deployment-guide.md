# Deployment and integration guide

Start with the [architecture diagram](../README.md#how-the-system-works)
and the [sample dashboard](../README.md#try-the-dashboard). Device names and
hardware addresses in the bundled examples are synthetic.

## Capabilities

- Passive packet capture and metadata extraction
- ARP and NDP spoofing detection
- Wi-Fi deauthentication flood detection
- Behavior-based flow analysis for beaconing, DNS anomalies, and bandwidth spikes
- Vulnerability enrichment through NVD lookups and local caching
- Threat-intelligence correlation for outbound traffic
- Persistent endpoint job tracking for scan and remediation workflows
- Standalone endpoint agent with authenticated local execution
- Web requests for endpoint scans and remediation, subject to operator approval
- Desktop dashboard built with PySide6
- Web dashboard built with Flask
- OpenClaw-ready skill and adapter structure for reuse inside the OpenClaw environment
- Deterministic mock data fallback when live backend output is not available

## Runtime Dependencies

Core packages are defined in `requirements.txt`:

- `scapy` for packet capture and protocol parsing
- `geoip2` for optional country-based enrichment
- `requests` for NVD and threat-intelligence HTTP calls
- `Flask` for the web dashboard
- `PySide6` for the optional desktop dashboard (`requirements-desktop.txt`)
- `psutil` for endpoint process and connection inspection
- `selenium` for router web-UI automation
- `webdriver-manager` for automatic ChromeDriver provisioning

Development dependencies are defined in `requirements-dev.txt`:

- `pytest` and `coverage` for automated tests and coverage reports
- `ruff` for linting and `build` for packaging

## Python Version

Use Python 3.11 or newer.

## Installation

From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
```

## Step-By-Step Deployment Guide

This section explains the full flow from installing the main controller machine to deploying endpoint agents on other machines.

### Recommended Architecture

- main machine: runs the dashboard/controller
- target machines: run the endpoint agent
- optional router integration: runs through the main machine and the configured router driver

### Step 1: Prepare The Main Machine

1. copy the full `network-guardian/` project directory to the main machine
2. create and activate a Python 3.11+ virtual environment
3. install `requirements.txt`
4. follow the [test setup](../README.md#tests-and-continuous-integration) to include desktop tests
5. for endpoint jobs, provide the matching agent token through the environment on both machines

Example:

```bash
cd network-guardian
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
```

The commands below assume the controller and agent processes inherit
`NETWORK_GUARDIAN_AGENT_TOKEN` from their environments. Router integration
also reads `ROUTER_PASSWORD` on the controller. Keep both values out of
version control. The sample dashboard requires neither variable.

### Step 2: Choose The Controller-To-Agent Routing Mode

You have two supported options:

- fixed target mode: the controller always sends agent jobs to one configured `endpoint_agent.base_url`
- per-device mode: the controller falls back to the selected device IP and port `8090`

Use fixed target mode when:

- you want the dashboard to always talk to one known agent host
- you are testing with a single remote machine

Use per-device mode when:

- each managed endpoint runs its own agent
- the selected device IP should be used automatically as the agent target

### Step 3: Configure The Main Machine

For a fixed remote agent, create or update `config.json` like this:

```json
{
  "endpoint_agent": {
    "base_url": "http://192.168.1.50:8090",
    "timeout_seconds": 30,
    "verify_tls": false
  },
  "router": {
    "model": "xiaomi_be6500",
    "ip": "192.168.31.1",
    "node_id": "router-primary",
    "node_name": "Main Router",
    "mesh_nodes": [
      {
        "ip": "192.168.31.2",
        "node_id": "router-mesh-1",
        "node_name": "Mesh Node 1"
      }
    ]
  }
}
```

Notes:

- you do not need to store the agent token in `config.json` if `NETWORK_GUARDIAN_AGENT_TOKEN` is already exported in the shell
- you do not need to store the router password in `config.json`; use `ROUTER_PASSWORD`
- if `endpoint_agent.base_url` is omitted, the controller will try `http://<device-ip>:8090`
- if you have multiple Xiaomi nodes, you can either add them under `router.mesh_nodes` or use a top-level `routers` array
- router inventory from multiple nodes is merged into one connected-device view by identity

### Step 4: Decide What To Copy To Each Remote Agent Machine

Recommended approach:

- copy the entire `network-guardian/` directory to the remote machine

This is the simplest and least error-prone option because the agent imports code outside `agent/`.

If you want the smallest practical agent-only bundle, copy at least:

```text
network-guardian/
├── agent/
│   ├── api.py
│   ├── auth.py
│   ├── config.py
│   ├── executor.py
│   ├── main.py
│   └── models.py
├── core/
│   └── endpoint_scanner.py
├── integrations/
│   └── threat_intel_manager.py
├── utils/
│   └── storage.py
└── requirements.txt
```

Optional but useful files for remote agents:

- `integrations/threat_intel_manager_cache.json` if you want cached threat-intelligence indicators available immediately
- `agent.wsgi` if you plan to run the agent behind a production WSGI server

If you are unsure, copy the whole project instead of building a minimal subset manually.

### Step 5: Install The Remote Agent Machine

Recommended full-project install on the remote machine:

```bash
cd network-guardian
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

If you copied only the minimal agent subset, the practical runtime requirements are:

```bash
python -m pip install Flask psutil requests
```

### Step 6: Start The Remote Agent

On the remote machine:

```bash
export NETWORK_GUARDIAN_AGENT_HOST='0.0.0.0'
export NETWORK_GUARDIAN_AGENT_PORT='8090'
python -m agent.main
```

What this does:

- starts the authenticated endpoint agent
- binds it to port `8090`
- allows the main machine to reach it over the network

### Step 7: Verify The Remote Agent

From the remote machine itself:

```bash
curl http://127.0.0.1:8090/health
```

From the main machine:

```bash
curl http://192.168.1.50:8090/health
```

You should get a JSON response with `status: ok`.

### Step 8: Start The Main Machine Dashboard

On the main machine, in a shell that already contains the same `NETWORK_GUARDIAN_AGENT_TOKEN`:

```bash
python gui_main.py
```

If the web dashboard needs live packet capture or active discovery permissions, start it with:

```bash
sudo -E python3 gui_main.py
```

`-E` preserves the exported environment variables so the dashboard still receives `ROUTER_PASSWORD` and `NETWORK_GUARDIAN_AGENT_TOKEN`.

If you want the desktop UI instead:

```bash
python -m gui.app
```

### Step 9: Use The Agent From The Dashboard

1. Choose **Run Agent Scan** on the device card. The controller creates a pending job.
2. Review the device and job in OpenClaw. A trusted operator must approve the request.
3. The controller claims the approved job and sends it to the target agent.
4. The agent runs the job locally. The controller stores the result in SQLite.

### Step 10: Understand What The Agent Scan Actually Does

`Run Agent Scan` is an endpoint IOC-style scan. It is not a full commercial antivirus engine.

It currently checks:

- running processes
- executable hashes
- active network connections
- matches against cached threat-intelligence indicators

It is useful for triage and suspicious-artifact detection on the target machine.

### Step 11: Verify End-To-End Operation

To verify the full setup:

1. open the dashboard on the main machine
2. confirm the target machine is reachable on `http://<agent-ip>:8090/health`
3. click `Run Agent Scan`
4. verify that a new job appears as pending and review it in OpenClaw
5. after operator approval, check the terminal status and stored result

If router integration is configured correctly, the dashboard should be able to refresh connected-client inventory from the router and merge that inventory with the local discovery snapshot.

## Main Entry Points

### Web Dashboard

```bash
python gui_main.py
```

Default URL:

```text
http://127.0.0.1:8080
```

The web dashboard now includes built-in automatic full-network scan controls:

- `Refresh Snapshot` runs one immediate full scan
- `Auto Scan` turns periodic full scans on or off
- the minutes field lets you choose the interval directly from the web UI
- `Save Interval` stores the selected interval even if automatic scanning is currently off

The connected-device view now also exposes richer inventory metadata when available:

- `Maker` from router inventory or `arp-scan` vendor output
- inferred device `Type`
- `Seen via` router node names or discovery sources
- `Link` type such as `wifi` or `wired`
- `SSID` when router inventory provides it
- agent-state labeling that distinguishes a shared controller target from a device that actually hosts the agent

Default automatic-scan interval:

- `60` minutes

The web scheduler runs on the server side, not in the browser, so it keeps its schedule even if the page is closed.

Automatic web-scan settings are persisted locally in:

- `dashboard_auto_scan.json`

Keep this file local by adding `/dashboard_auto_scan.json` to `.git/info/exclude`.

If port `8080` is already in use, the dashboard will automatically fall back to the next available port. You can also force a specific bind address with:

```bash
export NETWORK_GUARDIAN_WEB_HOST=127.0.0.1
export NETWORK_GUARDIAN_WEB_PORT=8081
```

### Desktop Dashboard

Install the optional desktop dependencies first: `python -m pip install -r requirements-desktop.txt`.

```bash
python -m gui.app
```

The desktop `Auto Monitor` mode now runs a full scan every hour by default.

If you want the dashboard to call a local endpoint agent, start it from a shell that already contains the same `NETWORK_GUARDIAN_AGENT_TOKEN` used by the agent process.

### Endpoint Agent

Set `NETWORK_GUARDIAN_AGENT_TOKEN` in the agent environment before starting it.
The controller needs the matching value for bearer authentication.

```bash
python -m agent.main
```

Default URL:

```text
http://127.0.0.1:8090
```

Optional agent bind overrides:

```bash
export NETWORK_GUARDIAN_AGENT_HOST=0.0.0.0
export NETWORK_GUARDIAN_AGENT_PORT=8090
```

Optional agent runtime policy:

```bash
export NETWORK_GUARDIAN_AGENT_ENABLE_DESTRUCTIVE_JOBS=true
export NETWORK_GUARDIAN_AGENT_ALLOW_PROCESS_TERMINATION=true
export NETWORK_GUARDIAN_AGENT_ALLOWED_FILE_ROOTS=/opt/guardian/samples:/tmp
export NETWORK_GUARDIAN_AGENT_QUARANTINE_DIR=/var/lib/network-guardian/quarantine
```

For process-managed or production-style deployments, import the WSGI app from `agent.wsgi:app` instead of relying on the CLI wrapper.

### Local and remote agent jobs

Start the agent on the target machine and the controller on the main machine.
For local testing, use two terminals on the same host. The
[controller configuration](#endpoint-agent-configuration) selects a fixed
agent or a per-device target. A shared agent URL alone does not tell you which
inventory device hosts the agent.

When it can match the running agent to a device, the dashboard shows
`Installed on` in the summary. Review pending jobs in OpenClaw before approval.

### Low-Level Monitor

This mode captures packets directly and may require elevated privileges:

```bash
sudo python sniffer_logic.py
```

### Advanced Threat-Hunting Pipeline

```bash
sudo python main.py --config config.example.json
```

## Project Structure

- `sniffer_logic.py` contains the low-level passive monitor
- `security_monitor.py` contains packet-level security detection and enrichment
- `main.py` runs the OOP threat-hunting pipeline
- `gui/` contains shared GUI runtime code, the desktop UI, and the web UI
- `agent/` contains the authenticated endpoint agent and local job executor
- `gui_main.py` is the CLI wrapper for the web dashboard
- `integration/` contains adapter and scan-service glue for the dashboards
- `integration/openclaw_adapter.py` contains the dedicated OpenClaw adapter contract
- `core/` contains packet processing, tracking, alerting, and service logic
- `detection/` contains behavior analyzers and vulnerability correlation
- `integrations/` contains NVD and threat-intelligence clients
- `SKILL.md` defines how this project is exposed as an OpenClaw capability
- `mock_data/` contains deterministic sample data for development and demos
- `tests/` contains automated regression tests

## Shared GUI Data Flow

Both dashboard modes read the same backend-oriented JSON files:

1. `network_alerts.json`
2. `mock_data/security_snapshot.json`

The dashboards read the live snapshot first and fall back to the sample when
needed. The backend adapter calls `merge_device_inventory` to combine snapshot
and router records, then builds the same view models for both dashboards.

For the web dashboard, automatic-scan scheduler settings are stored separately in `dashboard_auto_scan.json`.

## OpenClaw Integration

OpenClaw should use `openclaw_adapter.py` as the stable project entrypoint. That file re-exports the dedicated adapter from `integration/openclaw_adapter.py`.

The adapter builds a status response from one inventory snapshot. It uses
all pending jobs and alerts for recommendations before trimming lists for
display. `pending_approvals_omitted` gives the number of pending requests
outside the displayed list.

Web submissions create pending jobs. After operator review, the OpenClaw
adapter's `approve_job` method records approval. A conditional database update
allows one worker to claim the job. The controller persists the terminal state
and result together. Repeated approval of a completed job returns its existing
result. If a worker stops before recording the result, check the endpoint
before submitting another job.

## Configuration compatibility

The monitor reads network ranges, detection windows, storage settings and
NVD options from the [sample configuration](../config.example.json). Set
`packet_store_enabled` to the JSON boolean `true` to retain up to 10,000 packet
metadata records per device within the retention window.

Older JSON files with `trusted_domains` or `trusted_ips` still load. These
unused settings never filtered observations. Python callers should remove
both arguments from `MonitoringConfig` and use keywords for the other fields.

## Endpoint Agent Configuration

The controller can submit scan and remediation jobs to an endpoint agent through the `endpoint_agent` section in `config.example.json`.

Supported keys:

- `base_url` for a fixed agent target such as `http://endpoint-agent.local:8090`
- `token` for bearer-token authentication
- `timeout_seconds` for controller-to-agent request timeouts
- `verify_tls` to enable or disable TLS certificate verification when using HTTPS

If `base_url` is omitted, the controller falls back to the target device IP plus port `8090`.

If `token` is omitted in `config.json`, the controller can also use `NETWORK_GUARDIAN_AGENT_TOKEN` from the environment. This is the recommended local-development setup because it avoids storing the secret in the JSON config.

The endpoint agent itself is configured through environment variables rather than the controller JSON file. File-root restrictions and destructive job toggles are enforced on the endpoint side by the agent executor.

## Router Configuration And Secrets

Use [config.example.json](../config.example.json) as a template for a local
`config.json`. Supply `ROUTER_PASSWORD` through the controller environment.

The controller injects this value at runtime and does not persist it back into `config.json`.

When the router driver supports it, the dashboard now uses the router's connected-client list as the authoritative source for which devices are currently online. Backend scan data is still used for risk, ports, CVEs, and exposure details, but router inventory decides which devices should appear as connected right now.

The controller supports two router configuration styles:

- one primary `router` with optional `mesh_nodes`
- a top-level `routers` array for explicit multi-router inventory

Example with `mesh_nodes`:

```json
{
  "router": {
    "model": "xiaomi_be6500",
    "ip": "192.168.31.1",
    "node_id": "router-primary",
    "node_name": "Main Router",
    "mesh_nodes": [
      {
        "ip": "192.168.31.2",
        "node_id": "router-mesh-1",
        "node_name": "Mesh Node 1"
      }
    ]
  }
}
```

Equivalent explicit multi-router form:

```json
{
  "routers": [
    {
      "model": "xiaomi_be6500",
      "ip": "192.168.31.1",
      "node_id": "router-primary",
      "node_name": "Main Router"
    },
    {
      "model": "xiaomi_be6500",
      "ip": "192.168.31.2",
      "node_id": "router-mesh-1",
      "node_name": "Mesh Node 1"
    }
  ]
}
```

When multiple router nodes are configured and reachable, their connected-client inventories are aggregated into one deduplicated device list. The UI can then show which node saw the device through `Seen via`, plus `Link` and `SSID` when the router provides those fields.

For Xiaomi router inventory, the controller can query one or more configurable client-list API paths. If your firmware uses a different endpoint, override it in router config:

```json
"router": {
  "model": "xiaomi_be6500",
  "ip": "192.168.31.1",
  "client_list_method": "GET",
  "client_list_paths": [
    "/cgi-bin/luci/api/xqnetwork/get_connected_device_list",
    "/cgi-bin/luci/api/misystem/devicelist"
  ]
}
```

If router inventory works, stale or duplicate snapshot-only devices should no longer dominate the dashboard. If router inventory does not return any clients, the dashboard falls back to the local scan snapshot.

To inspect router-side discovery directly, use:

- `GET /api/router/clients`

That route returns:

- normalized connected clients
- `client_count`
- non-sensitive diagnostics showing which router inventory sources were tried

For Xiaomi routers, the controller now probes:

- connected-client endpoints
- DHCP lease endpoints
- ARP table endpoints

and it tries both `GET` and `POST` when needed.

If one mesh node returns clients and another does not, the dashboard still merges whatever authoritative router data it can collect and falls back to local active/passive discovery for the missing node.

The TP-Link Archer driver inherits the shared browser driver and defaults to
`http://192.168.0.1` when no address is configured. Both require a nonempty
text password. For Selenium-based router drivers:

- install Google Chrome or Chromium
- install the Python dependencies from `requirements.txt`
- optionally set `chromedriver_path` in router config if you do not want `webdriver-manager` to download ChromeDriver automatically

## Management API Security

The management endpoints that configure router drivers require an API key in the `X-API-Key` header.

Configure `NETWORK_GUARDIAN_MANAGEMENT_API_KEY` in the environment for the
standalone management portals. The main dashboard uses separate routes.

## Web Job APIs

The Flask dashboard now exposes controller-side job routes:

- `GET /api/jobs` to list recent endpoint jobs
- `GET /api/jobs/<job_id>` to inspect one job and its result
- `POST /api/jobs/scan` to request an endpoint scan
- `POST /api/jobs/remediate` to request remediation

Both POST routes return HTTP 202 for accepted requests. Approval happens
through [OpenClaw](#openclaw-integration).

## Output Files

- `network_alerts.json` stores the main security snapshot consumed by the dashboards
- `network_audit.json` stores audit-oriented monitoring output
- `nvd_cache.json` stores cached vulnerability records
- `network_guardian.db` is the default SQLite store for controller jobs and results
- `integrations/threat_intel_cache.json` stores cached threat-intelligence feed data

## Expected Snapshot Shape

See the [complete sample snapshot](../mock_data/security_snapshot.json).
Each device has an assessment and the `network_summary` aggregates those
assessments. The test suite recalculates the sample risk levels, explanations,
and overall summary with the same risk engine used by the application.

## Development and Testing

Follow the [CI reproduction steps](../README.md#tests-and-continuous-integration)
to install the Qt dependencies, run the offline suite and check aggregate
coverage. The tests exercise simulated devices and temporary data stores.

## Notes

- Live packet capture and active network discovery may require `sudo` or administrator privileges.
- When the web dashboard needs elevated packet-capture access, prefer `sudo -E python3 gui_main.py` so exported environment variables remain available.
- The web dashboard automatic-scan scheduler uses the interval configured in the UI, in minutes, and persists it to `dashboard_auto_scan.json`.
- The web dashboard must be opened through the Flask server. Do not open `gui/index.html` directly as a `file://` page.
- Mock data is intended for demo and development use only.
- The project currently uses Flask’s built-in development server for the web dashboard.
- GeoIP-based enrichment is optional and depends on a locally available GeoIP database.
- The endpoint agent currently uses bearer-token authentication. Use a unique token per environment.
- The endpoint agent CLI refuses to start without `NETWORK_GUARDIAN_AGENT_TOKEN`.
- The endpoint agent can expose a production-style WSGI entrypoint through `agent.wsgi:app`.
- The management API requires `NETWORK_GUARDIAN_MANAGEMENT_API_KEY`.
- Router passwords are read from `ROUTER_PASSWORD`, not from `config.json`.

## Troubleshooting

If the web dashboard starts but appears empty:

- Verify `http://127.0.0.1:8080/health`
- Verify `http://127.0.0.1:8080/api/dashboard`
- Check whether `network_alerts.json` exists and contains valid JSON
- Check whether `dashboard_auto_scan.json` contains a valid persisted interval if automatic scanning behaves unexpectedly
- If no live backend output exists, confirm that `mock_data/security_snapshot.json` is present

If live capture fails:

- Restart the web dashboard with `sudo -E python3 gui_main.py`
- Use `-E` so `ROUTER_PASSWORD` and `NETWORK_GUARDIAN_AGENT_TOKEN` are not lost under `sudo`

- Confirm the interface has permission for packet capture
- Run the capture-oriented commands with elevated privileges
- Verify that `scapy` installed correctly inside the active virtual environment

If automatic web scanning does not behave as expected:

- Open the web dashboard and confirm the `Auto Scan` state is what you expect
- Check the minutes field and save it again if needed
- Restart the server if you changed code or deployment settings
- Inspect `dashboard_auto_scan.json` to confirm the persisted `enabled` and `interval_minutes` values

If controller-driven endpoint actions fail:

- Confirm the agent is running on the expected host and port
- Confirm `endpoint_agent.token` matches `NETWORK_GUARDIAN_AGENT_TOKEN`
- Verify the target endpoint is reachable from the controller
- Check whether the agent returned a job-specific error in its logs

If the web dashboard does not start:

- Check whether another process is already using port `8080`
- Let the dashboard fall back automatically, or set `NETWORK_GUARDIAN_WEB_PORT`
- Open the exact port reported in the Flask startup log

If router automation fails:

- Confirm `ROUTER_PASSWORD` is set in the shell that starts the controller
- Confirm the configured router model matches the active router driver
- If you are using a mesh, confirm every node IP is present in `router.mesh_nodes` or in the top-level `routers` array
- Inspect `GET /api/router/clients` and confirm that diagnostics include all configured router nodes
- For Selenium-based drivers, confirm Chrome or Chromium is installed
- If automatic driver download is blocked, set `chromedriver_path` explicitly in router config
