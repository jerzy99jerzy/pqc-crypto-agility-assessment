# CLAUDE.md

Rules for an AI coding session in this repository. `ENGINEERING.md` is the
standard, `CONTRIBUTING.md` the invariants, and `make verify` the gate; this
file holds what a session needs before its first command.

## Before the first command

```bash
pwd
git rev-parse --show-toplevel
git remote -v
```

The top level must be this repository. Commits have landed in a sibling
repository twice, from a stray `.git` in a parent directory.

## Pushing and releasing

- A session does not push to `main`, does not create or push a tag, and does
  not merge a pull request. `main` takes changes through a pull request only,
  for every committer.
- A session delivers either a branch with a pull request, or a patch series
  from `git format-patch` against current `origin/main`, with a
  `MANIFEST.sha256` the maintainer checks with `shasum -a 256 -c` before
  applying.
- One pull request carries one version increment or none. Inside a branch:
  code with its tests, then the documents, then the version bump alone.
  Pull requests merge by rebase; tags are cut by the maintainer on `main` after
  the merge.

## Commits

- Explicit file lists, never `git add -A` or `git add .`. `git status --short`
  and `git diff --cached --stat` before every commit.
- English, imperative mood, no em-dashes.
- A new test is run against the previous release and fails there.

## Prose and command blocks

- The prose rules are in `CONTRIBUTING.md`, and `make lint-prose` checks the
  ones a machine can. A changelog entry names the defect. Every number comes
  from a command, and the sentence that carries it says where it came from; no
  bracketed provenance labels.
- Command blocks are complete and safe to paste into zsh: no inline `#`
  comments, globs quoted, no placeholders, since `<` is a redirection there.

## Scope

No third-party host is added to the active allowlist, no raw per-host record is
committed, and no organisation is named next to a vulnerability label.
