# approvals-lint

Static linter for Claude Approvals policy files and classifier definitions.

- `index.html` is the offline web build served by GitHub Pages (CSP `default-src 'none'` plus hashes; no network).
- `approvals_lint.py` is the CLI to run in CI as the real gate: `python3 approvals_lint.py --repo . --fail-on high`.
- `web/` has the source, tests and build (`npm ci --ignore-scripts && npm run build`; `web/index.html` must equal root `index.html`).
- `abuse_repo/` is the test fixture; it is intentionally broken.

The page is a drafting aid; it enforces nothing.
