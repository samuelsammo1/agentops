# AgentOps

An AI-powered operations command centre for developers, built with Python, FastAPI, SQLite, Google Gemini, and GitHub integration through Fly.io Sprites.

## Features

- Multi-user authentication
- Task management and priorities
- Activity tracking
- GitHub repository intelligence
- Gemini-powered AI recommendations
- Administrative access controls

## Live Demo

https://agentops-canzs.sprites.app

## Configuration

Copy `.env.example` to `.env` and configure `GITHUB_GATEWAY_URL`, `GITHUB_REPOSITORY`, `GEMINI_API_KEY`, `GEMINI_MODEL`, and `COOKIE_SECURE`.

Never commit credentials, `.env`, or database files.

## Local Setup

Requires Python 3.11 or later.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn backend.main:app --host 0.0.0.0 --port 8080
```

## License

No open-source license has been assigned.
