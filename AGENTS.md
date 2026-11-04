# Repository Guidelines

## Project Structure & Module Organization
This repository contains a Python 3.11+ Network Guardian skill and local monitoring application. Core monitoring and orchestration logic lives in `core/` and detection rules live in `detection/`. External integrations and adapters are in `integration/`, `integrations/`, and `openclaw_adapter.py`. User-facing entrypoints include `guardian_main.py` for backend runs, `gui_main.py` plus `gui/` for the Flask dashboard, and `agent/main.py` for endpoint-agent execution. Tests are under `tests/`, demo fixtures are in `mock_data/`, and supplemental documentation belongs in `docs/`.

## Build, Test, and Development Commands
There is no separate build step. Run commands from the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
pytest -q
python guardian_main.py --once
python gui_main.py
NETWORK_GUARDIAN_AGENT_TOKEN=dev-token python -m agent.main
```

Use `pytest -q` for the full test suite, `guardian_main.py --once` for one backend scan cycle, `gui_main.py` for the local dashboard, and `agent.main` for endpoint-side testing.

## Coding Style & Naming Conventions
Follow existing Python style: 4-space indentation, explicit imports, module docstrings, and type hints for public functions. New modules should include `from __future__ import annotations`. Use `snake_case` for modules, functions, and variables; `PascalCase` for classes; and `UPPER_SNAKE_CASE` for constants and environment variables. No formatter or linter config is enforced, so keep changes PEP 8 compatible and diffs focused.

## Testing Guidelines
Add tests in `tests/` with `test_*.py` filenames. Prefer `pytest` style with fixtures and `monkeypatch`, while preserving compatibility with the existing mixed `pytest`/`unittest` suite. Cover new behavior, error paths, environment-driven configuration, security checks, and integration boundaries. Run `pytest -q` before submitting changes.

## Commit & Pull Request Guidelines
Recent history uses short, focused commit subjects such as `sniffer 1.0.2` and `Refine network guardian orchestration and discovery`. Keep commits concise, imperative, and scoped to one change. Pull requests should describe user-visible impact, list validation steps, link related issues, and include screenshots for dashboard changes.

## Security & Configuration Tips
Do not commit local secrets, runtime outputs, caches, databases, or generated JSON such as `config.json`, `network_alerts.json`, `dashboard_auto_scan.json`, or router credentials. Prefer environment variables including `ROUTER_PASSWORD`, `NETWORK_GUARDIAN_AGENT_TOKEN`, and `NETWORK_GUARDIAN_MANAGEMENT_API_KEY`.
