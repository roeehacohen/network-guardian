"""CLI entrypoint for the Network Guardian endpoint agent."""

from __future__ import annotations
from agent.auth import AGENT_TOKEN_ENV, AgentAuth
from agent.api import create_app
from agent.config import load_execution_policy_from_env, load_server_config_from_env
from agent.executor import AgentExecutor
from utils.logging import setup_logging, get_logger

try:
    from waitress import serve
except ImportError:
    serve = None

def main() -> None:
    """Run the endpoint agent server."""
    setup_logging()
    logger = get_logger(__name__)
    server_config = load_server_config_from_env()
    auth = AgentAuth.from_env()
    if not auth.is_configured():
        logger.error("missing_agent_token", env=AGENT_TOKEN_ENV)
        raise SystemExit(
            f"Missing agent token. Set {AGENT_TOKEN_ENV} before starting the endpoint agent."
        )

    execution_policy = load_execution_policy_from_env()
    executor = AgentExecutor(policy=execution_policy)
    app = create_app(auth=auth, executor=executor, logger=logger)

    logger.info(
        "agent_starting",
        host=server_config.host,
        port=server_config.port,
        destructive_jobs=execution_policy.destructive_jobs_enabled,
        process_termination=execution_policy.process_termination_enabled,
        production=bool(serve)
    )

    if serve:
        serve(app, host=server_config.host, port=server_config.port)
    else:
        app.run(
            host=server_config.host,
            port=server_config.port,
            debug=server_config.debug,
            threaded=server_config.threaded,
            use_reloader=False,
        )


if __name__ == "__main__":
    main()
