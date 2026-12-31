# CLAUDE.md

Guidance for Claude Code when working in this repository.

huntress_siem_library: a public library of tested ES|QL queries for Huntress Managed SIEM, one YAML file per query, used by people outside this repo. How to run a query, the tested search behavior and the field reference: [README.md](README.md). The query template, testing steps and PR checklist: [CONTRIBUTING.md](CONTRIBUTING.md).

The `workflow:*` skills and `claude-workflow` paths below are the maintainer's own setup. Contributors only need CONTRIBUTING.

## Critical rules

- **Ask before any new directory or non-query file.** Get the maintainer's approval each time, naming the exact paths. Approval for one path doesn't cover another. The repo's purpose is the shared queries.
- **Keep queries general.** One reusable query per need. When an idea fans out across sources or scenarios, propose the single general version first and point to existing queries for the rest. Narrow queries are only for published IOCs and documented events. A real incident the maintainer describes is context for the general need, not a request for a new query ([CONTRIBUTING](CONTRIBUTING.md#what-belongs-here)).
- **Planning docs stay local.** Specs, plans, test evidence and local tools live in `docs/superpowers/` and `.superpowers/`, hidden through `.git/info/exclude`. Never commit them, even when a skill's default is to commit the spec, and don't add them to a `.gitignore`. In a new clone, add both folders to that exclude file before writing a spec.
- **Nothing real in public text.** The Visibility row covers files, commit messages, PR and issue text. Describe behavior in general terms ("wide windows take longer", "rare") and invent every example value ([CONTRIBUTING](CONTRIBUTING.md#style)). Exact counts go only in the local test evidence.
- **Read [Read this first](README.md#read-this-first) before writing or running a query.** Never use `limit`, never tell anyone to search one UTC day at a time, and wait for Done before reading a result.

## Repo profile

| Key | Value |
|---|---|
| Owner and register | own repo (tacticalBeard-dev), structured |
| Merge method | merge commit (stacked PRs depend on it) |
| Gate | the lint command under Commands, 0 problems; result in the PR body. CI runs the same script on every push and PR |
| Release | none: a merge to `main` publishes |
| Tracker | GitHub issues |
| Doc-only commits to main | no |
| Worktrees | optional, for parallel work. The git-excluded planning docs and test evidence exist only in the main checkout, so read and write them there |
| High-risk gates | before every push, on any path: a new or changed query has returned a known row in Huntress in its final form, and the diff, commit messages and PR text are swept for client and tenant details, IPs and GUIDs. Lint skips this file, commits, PR text, names, hostnames, and the IPs and GUIDs in queries tagged `ioc` |
| Rules loading | path-scoped (no rules files yet) |
| Visibility | public. Never in a file, commit, PR or issue: client data, a value copied from logs, or anything that describes the maintainer's Huntress tenant (event counts, volumes, run times, host or tenant numbers, which sources or data types it has). The one exception is the PR checklist's line on whether a query returned rows |

## Workflow

The three paths are defined in `claude-workflow/standard/how-work-flows.md`.

| Trigger | Skill |
|---|---|
| This profile is missing or has an open row | `workflow:repo-setup` |
| **Small** path | No skill |
| **Behavior or uncertain** path | `superpowers:brainstorming`, spec review, `superpowers:writing-plans`, then `superpowers:subagent-driven-development` with TDD and review |
| A bug or a test failure | `superpowers:systematic-debugging`, then `superpowers:test-driven-development` |
| **High risk** path | The Behavior or uncertain skills, plus the profile's High-risk gates |
| Drafting or posting an issue, comment or PR text | `workflow:github-posting` |
| Branch work is done: gate, PR, merge, release, cleanup | `workflow:branch-finish` |
| Any check or task in Chrome | `workflow:browser-checks`, plus the section below |
| Memory review, or a rule note with no home | `workflow:memory-review` |

## Testing in Huntress from Chrome

The pages hold client rows, so these are stricter than `workflow:browser-checks`.

- Run a search by URL on the tenant's host: `/account/logs?query=...&time_range=...&commit=Search`. Never through the page's forms. A query that needs a real ID, IP or user is the maintainer's to run.
- Read results by script, returning only counts and non-identifying group values (operations, codes, categories). Never dump page text or form fields.
- Never take a screenshot, and never use the computer scroll action, because it returns one. When a raw search has to load older rows, the maintainer scrolls it to Done.
- To find field names, fetch a row's View link and return only the key paths.
- Keep each script poll under about 40 seconds. Two tabs in parallel work, but two heavy searches at once can end in "Aggregation stopped early".

## Rules index

No rules files yet. A new one gets a row here, and its directory needs approval first.

## Commands

```bash
uv run --no-project --python 3.12 --with pyyaml==6.0.2 python .github/scripts/lint.py
node C:/repos/claude-workflow/tools/check-repo.mjs .
```

Python is pinned to 3.12, as in CI: this PyYAML version has no prebuilt wheel for 3.15.
