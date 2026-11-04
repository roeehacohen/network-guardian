"""WSGI entrypoint for production deployments of the endpoint agent."""

from __future__ import annotations

from agent.api import create_app


app = create_app()
