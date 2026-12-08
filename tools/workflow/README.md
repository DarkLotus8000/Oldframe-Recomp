# Workflow infrastructure

Run `tools\iterate-parallel.cmd` to schedule independent stages concurrently. Use `--plan` for the graph, `--jobs 1` for serial scheduling or `--fresh` to disable checkpoint/IR evidence reuse. Existing iteration commands remain available.

Per-stage logs and wall timings are stored in `target/pipeline/`. Successful stage durations from the previous run prioritize the longest remaining dependency chain; this changes execution order, not the set of checks. The timing report includes stage start offsets, and `timings-history.tsv` records each run's job count, reuse setting, stage status and elapsed time. The scheduler displays the previous successful run with matching job count and reuse mode, and highlights large stage-time changes; cache state may differ, so these are observations rather than proof of a performance regression. Cargo test compilation timings remain visible while the test harness stays compact. After the initial formatting gate, original-executable analysis and runtime validation may overlap; the production probe requires both branches to pass. Focused runs also reuse startup generation only if the generator executable, applied policy, analysis index and every generated source/data file and discovery report match their receipt. Fresh and historical comparison runs still regenerate. The scheduler shares the detected logical-CPU budget among ready stages. A lone heavy stage can use the whole budget; lightweight stages reserve one slot. Use `--cpu-budget N` to lower the worker budget or `--jobs N` to cap overlapping stages. The budget limits configured worker pools, not every internal library thread. Long object compilation reports actual changing progress rather than generic repeated status lines. The command runs scheduler unit tests before starting the pipeline. Do not run a separate build or generation process alongside the scheduler.

## Manual disk maintenance

Close agents, game processes and build tools first. No automated workflow or agent should invoke cleanup.

- `tools\cleanup.cmd --inventory` lists logical sizes and file counts by artifact directory.
- `tools\cleanup.cmd` previews disposable incremental compiler caches.
- `tools\cleanup.cmd --build-cache` previews additional disposable Cargo artifacts.
- `tools\cleanup.cmd --duplicate-builds` also previews obsolete local Cargo target directories under `tools\native-cli` and `tools\workflow` if their cache marker is present. Current pipeline builds use the repository-level target directories.
- Add `--apply` to either preview command and type DELETE at the confirmation prompt to remove only those listed directories.

Add `--test-fixtures` to include retained small isolated test fixtures. The reusable `target/test-probe-cache` is protected so tests can run fresh against already compiled probes.

Original inputs, IR, Remill artifacts, regression evidence and vendored libraries are not cleanup candidates. Logical file sizes can overstate physical reclaimable disk space when files are hard-linked.

## Indexed IR storage

New IR shards retain their exact JSON representation and include a binary `.idx` sidecar with fixed-width function addresses, byte offsets and lengths. The manifest fingerprints both artifacts. Sparse integration and bridge queries use the sidecar to deserialize selected functions only. Historical shards still use the validated streaming JSON reader. The first generation after this change refreshes the shard cache; LLVM bitcode and object identities are unchanged.

The large LLVM audit and object inventories are stored as compact JSON to reduce disk usage and serialization overhead. They retain the same fields, schema and artifact validation. Other reports remain human-readable.

Native checkpoint verification records group durations in `target/startup-verification/native-group-timings.json` after a successful complete comparison. Subsequent parallel runs use those costs to distribute the groups more evenly across workers; new groups retain round-robin assignment until measured. Every checkpoint still executes freshly on the native side and output is restored to the original serial order before comparison. Timing hints do not authorize reuse of any verification results.

The scheduler separates the native tooling tests from runtime generation and checkpoint validation, using independent Cargo target directories. All three branches (tooling tests, runtime validation and executable-wide analysis) must pass before production probing. Standalone `tools\verify-all.cmd` still performs both test suites. By default the maximum number of concurrent stages and the worker budget equal the logical CPU count. The dependency graph and available worker slots determine actual concurrency. The new `timings-budgeted-history.tsv` records allocated workers and CPU budget separately from older measurements.

Use `tools\iterate-parallel.cmd "D:\Warframe 2012" --repeat 2` to measure a first run and its warm-cache successor in one invocation. Both runs perform the complete configured verification; the pipeline lock is held across the sequence, and execution stops on failure. The timing history retains both measurements. Nested startup emission and index metadata workers also respect the assigned stage budget.

Tooling regression tests run concurrently through the test harness; their nested IR reference pools use one worker per test to avoid multiplying worker counts. Startup generation cache lookups stream the analysis-index digest without loading the complete index, while retaining the same content-key format.

Worker allocation now favors expensive stages based on previous elapsed time multiplied by their allocated workers. Each ready admitted stage receives at least one slot; extra slots go to the largest estimated marginal time saving. This is a scheduling heuristic, not a claim of linear speedup. A single parallel stage may still use all available slots.

Runtime generation, runtime tests and binary compilation form the `runtime-build` stage. Independent checkpoint comparison and the final formatting gate form the dependent `validation` stage. This permits a fresh CPU allocation at the checkpoint boundary. Standalone `verify-all.cmd` still runs the entire sequence without splitting it.

Focused scheduled IR generation can reuse its complete output receipt when the original image, generator binary, index, semantic cache, Remill manifest, donor contracts, bindings and generation scope match exactly. Every shard, offset index, sidecar and successful Remill bitcode artifact is still checked. Fresh and comparison modes rebuild the dependency plan and validate the normal per-shard cache. A missing or damaged receipt falls back to generation. Input hashing and receipt checks share the assigned worker budget with dynamically balanced file work; key ordering is unchanged. An exact complete Remill frontier hit validates the current executable, translator and coverage identities, prior selection fingerprint, inventory and every bitcode artifact without reparsing the entire index or revalidating individual semantic-cache entries. A miss still performs full semantic validation.

Focused scheduling uses a rolling window of up to four successful runs with the same CPU budget, stage limit and reuse setting. Recent lower work estimates prevent cold compilation from crowding out expensive native verification on the next warm run. Measurements still compare actual elapsed time with the last successful run; this history affects scheduling only. When another active branch can unlock parallel work independently, the scheduler reserves only the shortfall after accounting for the prerequisite workers that must finish first. The console prints the worker budget once per invocation and the stage limit only when it is more restrictive; actual allocations remain in the timing TSV. The worker-slot occupancy metric measures allocated capacity over time, not actual processor utilization. Gross wall-time anomalies suggesting a paused console remain in raw timing history but are excluded from adaptive estimates and baseline comparisons.
