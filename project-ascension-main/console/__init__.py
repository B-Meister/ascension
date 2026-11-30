"""Project ASCENSION | Live Console.

A lightweight, standalone, local-only web interface (stdlib HTTP server +
vanilla HTML/JS/CSS frontend, no new framework dependency) for running the
configured local AI model interactively, recording a live terminal session,
and turning that session directly into a report through the existing
`modules.ai_engine` / `modules.reporting` pipeline.

Architecturally modeled on the "Lumen" reference tool: a single local
process serving both a JSON REST API and its own frontend on one port, with
an AI-request debug panel and strict local-only guardrails. See
`console/backend/server.py` for the entry point and `README.md` § "Live
Console" for usage.
"""
