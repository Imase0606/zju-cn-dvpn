# Repository Guidelines

## Project Structure

- `dvpn/blockchain/` contains the ledger, transaction models, and contracts for node registration, payments, and reputation.
- `dvpn/net/` implements the client, relay and exit nodes, tunnel protocol, encryption, and local target server.
- `dvpn/dashboard/` manages the demo cluster and HTTP server. Edit `dvpn/dashboard/static/index.html` for dashboard UI changes.
- `tests/` contains unit and end-to-end tests. `docs/` holds the course report, presentation notes, and benchmark figures.

## Setup and Development Commands

Run commands from the repository root. The Python 3.11 project runs directly from source without a build step.

- `conda env create -f environment.yml` creates the environment. Run `conda activate dvpn` in each new shell.
- `python run_demo.py --port 8080` opens the dashboard at `http://127.0.0.1:8080` and starts the local HTTP proxy on port `10808`. Add `--no-browser` to skip opening a browser.
- `python -m pytest -v` runs the full suite.
- `python benchmarks/evaluate.py` regenerates four tracked PNGs and `benchmark_results.json` in `docs/figures/`. Review those changes before committing.

Keep demos and tests on loopback or an isolated local network.

## Coding Style and Naming

Use four spaces per indent, `snake_case` for functions and variables, `PascalCase` for classes, and `UPPER_SNAKE_CASE` for constants. Follow the surrounding type annotations and `asyncio` patterns. No formatter or linter is configured. Preserve UTF-8 when editing Chinese documentation.

## Testing Guidelines

Name pytest files `test_*.py` and functions `test_<behavior>`. Add focused tests for changed behavior. No minimum coverage percentage is configured.

For tunnel or routing changes, run `python -m pytest -v tests/test_dvpn_e2e.py`. In new end-to-end tests, use `await cluster.start(proxy_port=0)` to select a free port and call `await cluster.stop()` in `finally`.

## Commits and Pull Requests

The initial commit uses `feat:` followed by an imperative summary. Follow that pattern for features, for example `feat: show relay latency on the dashboard`.

Recommended PR details include a summary of the behavior change, links to relevant issues, and test commands with their results. Include a screenshot for visible dashboard changes.
