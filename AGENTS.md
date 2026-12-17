# AGENTS.md — SigmaOS-key-manager

## Build & Test

```sh
cargo build
cargo test
```

## Rules

- No unsafe code.
- NEVER store key material inline — metadata + references only.
- GPL-3.0-or-later.
- SigmaOS identity only.
- Docs live in the GitHub Wiki.

## Repository Skill

- Read `.agents/skills/sigmaos-key-manager-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
