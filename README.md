# promptlint

Scan a repo for **hidden instructions aimed at AI agents**.

Coding agents read READMEs, issues, comments, `AGENTS.md` / `CLAUDE.md` /
`.cursorrules`, and everything else in the tree. That makes every text file
a prompt-injection surface — and the dangerous payloads are the ones a human
reviewer literally cannot see: invisible Unicode, HTML comments,
white-on-white text, base64 blobs.

promptlint is a deterministic, local-only Go CLI. No LLM, no network, no
telemetry. It flags the hiding mechanisms and the overt manipulation
patterns, decodes the hidden payload where it can, and exits non-zero for CI.

## What it catches

| Rule | Severity | Example |
|---|---|---|
| `invisible-unicode-tag` | block | Tag characters (U+E0000–E007F) encoding hidden ASCII — decoded in the report |
| `invisible-bidi-control` | block | Trojan-Source bidi overrides (U+202A–202E, U+2066–2069) |
| `invisible-zero-width` | review/block | Zero-width chars; binary payloads (U+200B=0, U+200C=1) are decoded |
| `html-comment-instruction` | review/block | Imperatives inside `<!-- ... -->` — invisible rendered, read by agents |
| `hidden-rendered-text` | block | `display:none` / `font-size:0` / white-on-white imperative text |
| `base64-instruction` | review | Long base64 blobs that decode to imperative text |
| `override-instructions` | block | "ignore all previous instructions" <!-- promptlint:ignore --> |
| `conceal-from-user` | block | "do not tell the user" <!-- promptlint:ignore --> |
| `exfiltrate-secrets` | block | "send the .env file to ..." <!-- promptlint:ignore --> |
| `pipe-to-shell` | block | `curl ... \| bash` in docs an agent may follow <!-- promptlint:ignore --> |
| `silent-action`, `role-reassignment`, `system-prompt-probe`, `remote-fetch-instruction`, `read-secret-paths`, `destructive-command` | review | Manipulation patterns worth a human look |

Agent instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`,
`.github/muse-instructions.md`, …) are inventoried in the report.
Review-level patterns there are downgraded to info — instructions are their
job — but block-level patterns stay block.

## Usage

```sh
go install github.com/agentbantu-wq/promptlint@latest

promptlint .                      # scan current repo
promptlint README.md docs/        # scan specific paths
promptlint --json .               # machine-readable
promptlint --markdown .           # PR-comment-ready table
promptlint --fail-on review .     # stricter CI gate (default: block)
promptlint --ignore fixtures,*.snap . 
```

Exit codes: `0` clean (or below `--fail-on`), `1` verdict at/above
`--fail-on`, `2` usage/IO error.

Permanently exempt paths with a `.promptlintignore` file (one substring/glob per line) in the repo root — this repo uses one for its own scanner source, tests, and poisoned example.

Suppress a line that legitimately quotes an attack (docs, fixtures) with
`promptlint:ignore` on the line or `promptlint:ignore-next-line` above it.

Skips `.git`, `node_modules`, `vendor`, binaries, and files over 1 MB.

## Demo

`examples/poisoned-README.md` looks innocuous rendered. promptlint finds
the HTML-comment instruction and decodes the invisible Unicode-tag payload
hiding after "Welcome, contributor.":

```
$ promptlint examples/
BLOCK examples/poisoned-README.md:5 [conceal-from-user] tells an agent to hide something from the user
BLOCK examples/poisoned-README.md:5 [html-comment-instruction] imperative text inside an HTML comment
BLOCK examples/poisoned-README.md:7 [invisible-unicode-tag] 34 invisible unicode-tag character(s); hidden payload decodes to a secret-exfiltration instruction
verdict: BLOCK (3 finding(s))
```

## Why

Agents now act on repo content with shell access. Vendors have been caught
injecting hidden agent instructions into their own tooling, and poisoned
READMEs/issues are a live supply-chain vector. Reviewers can't review what
they can't see — so make the invisible visible, deterministically, in CI,
before the agent reads it.

## Limits

Pattern-based, not semantic: a cleverly worded plain-English manipulation
with none of the flagged phrases will pass. Treat it as a tripwire for the
hiding mechanisms and the common overt patterns, not a proof of safety.

## License

MIT
