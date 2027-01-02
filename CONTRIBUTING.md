# Contributing to Sharbh

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

Thank you for your interest in Sharbh. Contact the lead maintainer at `sarvex.jatasra@gmail.com` with questions.

## Before You Start

Start with [learn/README.md](./learn/README.md) (entry-door hub) and [learn/quickstart.md](./learn/quickstart.md) (5-minute offline smoke command).

Read these reference files next:

<!-- srx:sync:start:contributing_start -->
* [AGENTS.md](./AGENTS.md) for license boundaries, verdict tiers, naming, and writing standards.
* [principles/README.md](./principles/README.md) for all 15 normative core principles and conflict precedence.
* [README.md](./README.md) for project overview, `v0.1.0` workflow, and links to all 57 ADRs (56 accepted, 1 proposed).
* [dossiers/README.md](./dossiers/README.md) for all 1274 cataloged tool dossiers.
* [specs/README.md](./specs/README.md) for all 10 normative crate specifications (44 planned crates).
* [features/matrix.md](./features/matrix.md) for cross-ADE capabilities and subsystem owners.
<!-- srx:sync:end:contributing_start -->

## Contribution Workflow

1. Fork the repository and create a branch from `main`.
2. Enable the repository pre-commit hook with `cargo xtask install-hooks`.
3. Group each commit around one logical change.
4. Add a `Signed-off-by:` DCO 1.1 trailer with `git commit -s`.
   External fork pull requests do not require SSH signing. Maintainer commits to `main` and release tags require SSH signing via `.srx/allowed_signers`.
5. Follow ASD-STE100 Issue 9 rules in all docs, ADRs, specs, UI labels, and error text.
6. Local `pre-commit` hooks select checks by staged file paths. Server-side CI runs full repository checks on every pull request.
7. Open a pull request using the template in `.github/PULL_REQUEST_TEMPLATE.md`.

## Development Front-Doors and Bug/Feature Reports

Sharbh keeps all canonical agent instructions under `.agents/` (`.agents/rules/sharbh.md`, `.agents/doors/*.md`, `.agents/skills/`, and `.agents/hooks.yaml`). Fourteen command templates live under `.agents/doors/*.md`:

* `/brainstorm` — Run read-only interactive ideation to align scope before planning or drafting.
* `/hyperplan` — Run read-only two-stage research and blind cold-context planning.
* `/map` — Build a read-only codebase and dependency map.
* `/onboard` — Read-only onboarding tour for layout, quickstart, and local katas.
* `/start` — Verify local setup and create a persistent worktree.
* `/fix` — Run read-only intake, PR review, or Red-First fixes on GitHub issues.
* `/land` — Verify changes, commit with DCO, land, and remove the worktree.
* `/promote` — Promote a verified Refinery batch with one SSH signature.
* `/triage` — Review pending tracker items, `plan/`, and open issues.
* `/review` — Run a read-only cold review against Sharbh license, safety, and style rules.
* `/report` — Draft, redact, preview, and file a bug report or feature proposal.
* `/scout` — Discover ADEs and audit dossiers for build-grade product depth.
* `/recast` — Run two-phase Room A/B walkthroughs and verify bundles for `/ship`.
* `/ship` — Pick a `plan/` backlog feature, test it, and run a guarded release.

Run `cargo xtask flow agents render` (alias: `doors render`) after edits under `.agents/`.
Run `cargo xtask flow agents check` to verify rendered rules, doors, and hooks.
Run `cargo xtask backlog next` to inspect the next ready feature under `plan/`.

## Mandatory Standards

* **Clean-room license boundary:** Core code uses `Apache-2.0` (`LICENSE`). Allow only `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense`, `CC0-1.0`, or `Apache-2.0 WITH LLVM-exception`.
* **Excluded code:** Do not copy source code, prompts, templates, or schemas from proprietary, copyleft, source-available, `BSD-4-Clause`, or all-rights-reserved repositories.
* **No copyrighted ASD dictionary files:** Do not commit or bundle official ASD-STE100 dictionary files or specification text.
* **Single-word filenames:** Prefer single-word filenames for new authored files when one word stays clear.
* **Diagrams:** Use GitHub-compatible Mermaid (`flowchart TD` or `flowchart LR`). Do not add ASCII diagrams.
* **arXiv links:** Write every arXiv reference as a clickable Markdown link to `https://arxiv.org/abs/<id>`. Do not commit third-party PDF files.
* **Versioning:** Keep [VERSION](./VERSION) at `0.0.1` (`0.0.x`) during pre-ADE work. Reserve `0.1.0` for the first usable ADE. Verify parity with `cargo xtask version check`. Record every user-visible change in [CHANGELOG.md](./CHANGELOG.md).

## Licensing of Contributions

Contributions enter Sharbh under `Apache-2.0` via DCO 1.1 (`Signed-off-by:`, zero CLA). See [LICENSE](./LICENSE), [NOTICE](./NOTICE), [DCO](./DCO), and [TRADEMARKS.md](./TRADEMARKS.md).

For security issues, follow [SECURITY.md](./SECURITY.md) instead of opening a public pull request.
