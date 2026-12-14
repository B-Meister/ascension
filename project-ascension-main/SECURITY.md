# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 2.3.x   | :white_check_mark: |
| 2.2.x   | :white_check_mark: |
| < 2.2   | :x:                |

## Reporting a Vulnerability

We take the security of Project ASCENSION seriously. If you discover a security vulnerability, please follow these steps:

1.  **Do not open a public issue.**
2.  Report the vulnerability through your chain of command or directly to the ASCENSION development lead.
3.  Include a detailed description of the vulnerability and steps to reproduce.

We will acknowledge your report within 48 hours and provide a timeline for remediation.

## Security Features

- **Air-Gapped Operation**: Designed to run without internet access on isolated networks.
- **Local AI**: Uses local LLMs (Gemma 4 E4B via `llama-server` by default, or Ollama for alternative models) to prevent data leakage to external services.
- **Input Validation**: Strict validation on all file inputs, database operations, and user-supplied content.
- **HTML Sanitization**: All LLM-generated content is escaped before rendering in PDF/HTML exports.
- **Path Traversal Protection**: File operations validate against directory traversal attacks.
- **Rate Limiting**: Enforced limits on AI generation to prevent resource exhaustion.
- **Thread-Safe Database**: SQLite WAL mode with retry decorators for concurrent multi-operator access.
- **Session Integrity**: Atomic file writes with corruption recovery for session persistence.
