# Workflow

Run in CMD from the repository root.

```cmd
tools\iterate-next.cmd "D:\Warframe 2012"
```

The scheduler runs verification and production blocker discovery, then extracts the next evidence packets. Use `--startup-only` for focused startup work or `tools\next-evidence.cmd 3` to read the saved ranking without rerunning verification. See [AGENTS.md](../../AGENTS.md) and the [specialist reference](agent-reference.md).

## Options

| Option | Purpose |
| --- | --- |
| `--agent` | Concise console output; included by iterate-next |
| `--evidence-count N` | Evidence packet count (default 3) |
| `--fresh` | Disable evidence reuse |
| `--plan` | Show the dependency graph |
| `--jobs N` / `--cpu-budget N` | Limit concurrent stages / total workers |
| `--disk auto\|hdd\|ssd` / `--io-workers N` | Control disk contention |
| `--startup-budget N` | Production dispatch limit (default 16,777,216) |
| `--repeat N` / `--unbenchmarked` | Repeat measurements / isolate contended measurements |

Logs and timings are in `target/pipeline/`. Successful evidence reuse requires matching content identities; the production probe and native checkpoints still execute. Do not compare cold and warm timings as direct performance regressions or run concurrent builds/generation alongside the scheduler.

## Manual disk maintenance

Close agents, game processes and build tools first. Cleanup is user-only.

- `tools\cleanup.cmd --inventory`: list artifact sizes.
- `tools\cleanup.cmd`: preview disposable incremental caches.
- `tools\cleanup.cmd --build-cache`: include disposable build artifacts.
- `tools\cleanup.cmd --duplicate-builds`: include obsolete marked Cargo target directories.
- `--test-fixtures`: include retained isolated test fixtures.
- `--apply`: remove only the previewed directories after typing DELETE.

Original inputs, reusable evidence, IR, Remill artifacts and vendored libraries are protected. Logical sizes may overstate reclaimable disk space.
