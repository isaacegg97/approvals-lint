# approvals-lint (web)

Single-file, offline linter for Claude Approvals policy files (`.claude/approvals.yml`) and
classifier definitions (`.claude/classifiers/<name>/def.yml`).
Same rules as `../approvals_lint.py`, ported to JS. Paste a policy in, findings come out.
Nothing leaves the browser: the page's CSP is `default-src 'none'` plus hashes of its own
inline script and style, so it cannot make requests and cannot run any other script.

This is a drafting aid, not a gate. It enforces nothing. Run the Python CLI in CI on the PR
(`python3 approvals_lint.py --repo . --fail-on high`) for that.

## Deploy (GitHub Pages)
Commit `web/index.html` (the built, self-contained file) and serve it. If you embed it in
Confluence Cloud, allowlist your exact Pages host, not all of `github.io`.
Protect the repo: 2FA, branch protection, review on changes. Whoever can push controls what
the checker says.

## Rebuild / verify
    cd web
    npm ci --ignore-scripts      # deps: yaml@2.9.1, esbuild@0.28.2 (exact pins, lockfile committed)
    npm run build                # writes index.html, prints the CSP
    npm test                     # parity vs the Python CLI on the fixtures incl. ../abuse_repo (needs python3 + PyYAML)
    node edge.mjs                # parity on odd-YAML cases

`index.html` is deterministic from the source, so a reviewer can rebuild and diff it.

## What it checks
Two families, both on purpose:
- Correctness, from the docs: schema and refusals (S*), condition grammar (C001: no NOT, quoting of
  logins, AND/OR mixing, parentheses, unknown facts/classifiers), override order and dead overrides (C002),
  seat sets that can never fill (C003), `reuse` set on some rules only (C004), `advisory`/`findings`
  gotchas (C005), unused locals (C007), `run: parallel` cost (C008), classifier definitions (D001-D008),
  and policy-to-definition cross-checks (output names, values, ranges, tools; C001/C006).
- Abuse of the permissions: policy self-weakening and shadowing (`.yaml`, subdirectory policy files,
  classifier defs/prompts, REVIEW.md, CODEOWNERS in 3 places, CI/devcontainer/husky/.npmrc/...) (X*, N001, P007, P008, S008),
  model-steerable relaxations (X002, G003, V010), seat accounting (G001, G002, G004),
  classifier tool grants (D004: `code` + `comment`/`labels`/`reviewers` is HIGH), unbounded spend (D006),
  invisible/bidi/non-ASCII characters (T001-T003).
Each finding is tagged `doc` (the reference says so) or `heuristic` (judgment).

## Using classifier definitions here
The path decides the kind. Add a pane per definition at `.claude/classifiers/<name>/def.yml`
(optionally a `prompt.md` pane beside it). Tick "these files are the whole repo" and a `repo/<name>`
with no definition becomes an error; otherwise it is an INFO note.

## Known differences from the CLI
- No `--repo` walk; paste each file and set its repo path (the path decides the directory scope and kind).
- `prompt.md` presence is only known if you paste it (or tick the whole-repo box, which then treats absence as missing).
- JS `yaml` is YAML 1.2, PyYAML is 1.1 (e.g. `yes`/`on` are strings here, booleans there). Bare yes/no/on/off in classifier `outputs.values` are caught from the raw text in both.
- Message wording differs slightly in a few parser-level errors; ids, severities and rules match.
