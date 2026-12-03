# Contributing

Thank you for wanting to help. This project welcomes bug fixes and small feature additions.

## Before you start

- Search existing [issues](https://github.com/vab/torblock/issues)
  to avoid duplicates.
- For anything larger than a one-line fix, open an issue first to
  discuss the approach.

## Prerequisites

- [uv](https://docs.astral.sh/uv/)

No other setup is needed — `uv` handles the virtual environment,
Python version, and dependency resolution automatically.

## Development setup

```bash
git clone https://github.com/vab/torblock.git
cd torblock

uv sync          # creates .venv, installs all deps from uv.lock
uv run pytest    # verify everything works
```

## License

By contributing, you agree to surrender the copyright on your contributions and place them in the public domain.

Do not make contributions that include code or content that are not already in the public domain or that you do not have the authority to place in the public domain.
