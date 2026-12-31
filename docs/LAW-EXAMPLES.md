# Law Examples

A collection of laws you can copy, adapt, and use in your own repository.
No laws are enabled by default.

Choose a category. Each law ID links to its definition in [examples](../examples/).
Select **Cases** to see what the law accepts and what it reports.

| Category | Use it to |
| --- | --- |
| [Architecture](#architecture) | Keep dependency layers, public APIs and host bridges separate. |
| [Ownership](#ownership) | Give a parser, schema, file write or command one owner. |
| [Command-line switches](#command-line-switches) | Keep switch names short and give each letter one meaning. |
| [Manifests and releases](#manifests-and-releases) | Check package metadata, workspace settings and version compatibility. |
| [CI and deployment](#ci-and-deployment) | Preserve required checks and control deployment settings. |
| [Change contracts](#change-contracts) | Pair implementation changes with the right specification or test. |
| [Testing](#testing) | Keep tests active, independent and tied to observable results. |
| [Security and system access](#security-and-system-access) | Route sensitive operations through approved modules. |
| [Agent hooks](#agent-hooks) | Check tool requests and session activity. |
| [Agent instructions](#agent-instructions) | Keep skills, paths and commands in sync with the repository. |
| [Performance](#performance) | Find repeated work and blocking calls. |
| [Code structure](#code-structure) | Check module layout, functions and error handling. |
| [Unused code](#unused-code) | Find candidates for removal. |
| [Documentation](#documentation) | Check links and apply a writing style. |

## Architecture

| Law | Purpose | Tests |
| --- | --- | --- |
| [`arch/no-import-cycles`](../examples/architecture.dl#L3) | Find modules that import each other directly or through other modules. | [Cases](../examples/architecture.test.toml#L6) |
| [`arch/no-production-import-cycles`](../examples/import-graph.dl#L3) | Report only runtime cycles entirely within production JS/TS files. Adapt `production` to your repository layout. | [Cases](../examples/import-graph.test.toml#L4) |
| [`arch/unresolved-imports`](../examples/import-graph.dl#L25) | Report each static JS/TS request with no matching workspace target, including external packages. A declaration alone satisfies type imports but not runtime uses. This does not check installed packages. | [Cases](../examples/import-graph.test.toml#L40) |
| [`ci-guard/no-cross-zone-import`](../examples/ci-guard.dl#L39) | Keep `common/` independent of `src/ui/` using resolved imports, including aliases. | [Cases](../examples/ci-guard.test.toml#L130) |
| [`arch/no-runtime-builtins-in-shared`](../examples/architecture.dl#L12) | Keep Node.js modules such as `fs` out of shared and renderer code. | [Cases](../examples/architecture.test.toml#L22) |
| [`arch/no-host-bridge-globals`](../examples/architecture.dl#L23) | Route access to `window.api` and `window.electronAPI` through the host bridge. | [Cases](../examples/architecture.test.toml#L43) |
| [`arch/no-bare-ipc-registration`](../examples/architecture.dl#L35) | Centralize `ipcMain.handle` registration in the IPC bridge. | [Cases](../examples/architecture.test.toml#L82) |
| [`arch/no-public-glob-reexports`](../examples/architecture.dl#L47) | Require Rust modules to name the symbols they re-export. | [Cases](../examples/architecture.test.toml#L100) |
| [`arch/no-owned-style-override`](../examples/architecture.dl#L117) | Keep button colors, spacing and shape under design-system control. | [Cases](../examples/architecture.test.toml#L173) |
| [`rust/no-module-cycles`](../examples/rust-guards.dl#L108) | Find cycles in the Rust module graph. | [Cases](../examples/rust-guards.test.toml#L284) |
| [`arch/domain-dependencies`](../examples/architecture.dl#L127) | Keep direct `app-` dependencies out of the Rust domain crate. | [Cases](../examples/architecture.test.toml#L219) |

## Ownership

| Law | Purpose | Tests |
| --- | --- | --- |
| [`arch/single-owner-state-write`](../examples/architecture.dl#L56) | Find Rust functions outside the state and config modules that call a writer directly or indirectly. | [Cases](../examples/architecture.test.toml#L110) |
| [`arch/single-owner-schema-struct`](../examples/architecture.dl#L95) | Keep the Rust definitions of `ConfigSchema` and `StateRecord` in the schema module. | [Cases](../examples/architecture.test.toml#L139) |
| [`arch/single-owner-parser`](../examples/architecture.dl#L106) | Keep one TypeScript implementation of `parseFrontmatter`. | [Cases](../examples/architecture.test.toml#L156) |
| [`rust/single-owner-canonical-fn`](../examples/rust-guards.dl#L3) | Reserve the production definition of `canonical_commit` for `src/submit.rs`. | [Cases](../examples/rust-guards.test.toml#L8) |
| [`rust/no-raw-git-command-outside-owner`](../examples/rust-guards.dl#L14) | Route Rust Git process creation through `src/git.rs`. | [Cases](../examples/rust-guards.test.toml#L31) |
| [`registry/no-duplicate-command-owners`](../examples/data-registry.dl#L26) | Give each CLI command one entry ID in the ownership registry. | [Cases](../examples/data-registry.test.toml#L64) |
| [`app/settings-writer`](../examples/architecture.dl#L138) | Reserve `fs.writeFileSync` calls with the literal path `settings.json` for the settings store. | [Cases](../examples/architecture.test.toml#L240) |
| [`storage/format-owner`](../examples/architecture.dl#L149) | Keep the definition of `FORMAT_VERSION` in `src/format.rs` instead of other Rust source modules. | [Cases](../examples/architecture.test.toml#L267) |

## Command-line switches

| Law | Purpose | Tests |
| --- | --- | --- |
| [`cli/single-letter-switches`](../examples/cli-switches.dl#L7) | Require one dash and one letter or digit for each published switch. | [Cases](../examples/cli-switches.test.toml#L8) |
| [`cli/no-long-switch-in-parser`](../examples/cli-switches.dl#L22) | Find long switches that a Rust parser accepts and the catalog omits. | [Cases](../examples/cli-switches.test.toml#L35) |
| [`cli/no-global-switch-reuse`](../examples/cli-switches.dl#L43) | Stop a command from giving a global switch a second meaning. | [Cases](../examples/cli-switches.test.toml#L91) |
| [`cli/reserved-switch-owner`](../examples/cli-switches.dl#L59) | Let one module read a reserved switch such as `-z`. | [Cases](../examples/cli-switches.test.toml#L118) |
| [`cli/switch-one-meaning`](../examples/cli-switches.dl#L71) | Keep one meaning and one value shape for shared switches such as `-n`, `-f` and `-m`. | [Cases](../examples/cli-switches.test.toml#L158) |

## Manifests and releases

| Law | Purpose | Tests |
| --- | --- | --- |
| [`toml/no-parse-errors`](../examples/toml-manifest.dl#L3) | Report syntax errors in TOML files. | [Cases](../examples/toml-manifest.test.toml#L8) |
| [`toml/cargo-no-wildcard-dependency`](../examples/toml-manifest.dl#L12) | Require a version other than `*` for Cargo dependencies. | [Cases](../examples/toml-manifest.test.toml#L31) |
| [`toml/cargo-pin-git-dependency`](../examples/toml-manifest.dl#L37) | Require a revision or tag for Cargo dependencies from Git. | [Cases](../examples/toml-manifest.test.toml#L58) |
| [`toml/cargo-require-edition-and-license`](../examples/toml-manifest.dl#L54) | Require a Rust edition and a license or license file for each package. | [Cases](../examples/toml-manifest.test.toml#L70) |
| [`toml/cargo-bin-path-must-exist`](../examples/toml-manifest.dl#L78) | Resolve each explicit binary path relative to its Cargo manifest and check that the file exists. | [Cases](../examples/toml-manifest.test.toml#L104) |
| [`toml/pyproject-no-unpinned-deps`](../examples/toml-manifest.dl#L92) | Require a version constraint or direct reference for Python project dependencies. | [Cases](../examples/toml-manifest.test.toml#L153) |
| [`workspace/inherit-lints`](../examples/toml-manifest.dl#L105) | Require each `crates/<name>/Cargo.toml` to opt in to workspace lints. | [Cases](../examples/toml-manifest.test.toml#L169) |
| [`release/compatible-host`](../examples/data-registry.dl#L108) | Match the plugin version and minimum host version to the same entry in the compatibility table. | [Cases](../examples/data-registry.test.toml#L172) |

## CI and deployment

| Law | Purpose | Tests |
| --- | --- | --- |
| [`ci-guard/fail-closed-config-parse`](../examples/ci-guard.dl#L3) | Report malformed JSON, JSONC, TOML and YAML before checking their fields. | [Cases](../examples/ci-guard.test.toml#L8) |
| [`ci-guard/no-lint-rule-downgrade`](../examples/ci-guard.dl#L11) | Keep error-level ESLint and Oxlint rules at error level relative to the Git base. | [Cases](../examples/ci-guard.test.toml#L36) |
| [`yaml/no-parse-errors`](../examples/yaml-ci.dl#L3) | Report invalid YAML documents. | [Cases](../examples/yaml-ci.test.toml#L8) |
| [`yaml/ci-required-test-step`](../examples/yaml-ci.dl#L49) | Require a recognized test command in each GitHub Actions job with steps. | [Cases](../examples/yaml-ci.test.toml#L114) |
| [`yaml/no-ci-continue-on-error`](../examples/yaml-ci.dl#L12) | Keep `continue-on-error: true` out of workflows. | [Cases](../examples/yaml-ci.test.toml#L31) |
| [`yaml/no-ci-error-swallowing`](../examples/yaml-ci.dl#L23) | Flag workflow commands that mask a nonzero exit status. | [Cases](../examples/yaml-ci.test.toml#L60) |
| [`yaml/pin-third-party-actions`](../examples/yaml-ci.dl#L35) | Pin external GitHub Actions to full commit IDs. | [Cases](../examples/yaml-ci.test.toml#L96) |
| [`yaml/k8s-no-privileged-container`](../examples/yaml-ci.dl#L75) | Disallow privileged containers in Kubernetes manifests. | [Cases](../examples/yaml-ci.test.toml#L204) |
| [`yaml/k8s-no-latest-image`](../examples/yaml-ci.dl#L86) | Require an explicit image tag other than `latest` or a digest. | [Cases](../examples/yaml-ci.test.toml#L250) |

## Change contracts

The `registry/` laws use `golden-paths.json`, YAML or TOML. The `testing/`
laws below use [`golden_paths.json`](GOLDEN-REGISTRY.md).

| Law | Purpose | Tests |
| --- | --- | --- |
| [`registry/owner-files-must-exist`](../examples/data-registry.dl#L49) | Check that each file listed as an owner exists. | [Cases](../examples/data-registry.test.toml#L95) |
| [`registry/drift-watch-subset-of-owners`](../examples/data-registry.dl#L3) | Require each watched file to belong to the same registry entry. | [Cases](../examples/data-registry.test.toml#L8) |
| [`registry/spec-artifact-must-exist`](../examples/data-registry.dl#L66) | Require a `specs/<id>.md` document for each entry. | [Cases](../examples/data-registry.test.toml#L115) |
| [`registry/drift-lock-requires-oracle-update`](../examples/data-registry.dl#L83) | When a watched file changes, require a change to a reference test listed in that entry's `oracle_files`. | [Cases](../examples/data-registry.test.toml#L129) |
| [`testing/golden-registry-valid-json`](../examples/testing.dl#L54) | Check that the JSON registry parses. | [Cases](../examples/testing.test.toml#L132) |
| [`testing/golden-registry-no-missing-files`](../examples/testing.dl#L64) | Check the paths to specifications, owners, entry points and guards. | [Cases](../examples/testing.test.toml#L146) |
| [`testing/golden-registry-self-guarded`](../examples/testing.dl#L76) | Include the registry itself in its list of protected files. | [Cases](../examples/testing.test.toml#L162) |

## Testing

| Law | Purpose | Tests |
| --- | --- | --- |
| [`testing/no-ignored-tests`](../examples/testing.dl#L3) | Report skipped tests such as Rust `#[ignore]` and TypeScript `test.skip`. | [Cases](../examples/testing.test.toml#L6) |
| [`testing/no-focused-tests`](../examples/testing.dl#L12) | Keep `.only` off test cases and suites so the full selection runs. | [Cases](../examples/testing.test.toml#L36) |
| [`testing/no-test-sleep`](../examples/testing.dl#L22) | Replace fixed sleeps and `waitForTimeout` in tests with a completion signal. | [Cases](../examples/testing.test.toml#L76) |
| [`testing/no-networkidle-wait`](../examples/testing.dl#L32) | Prefer a visible result or specific response to a `networkidle` wait. | [Cases](../examples/testing.test.toml#L99) |
| [`testing/oracle-model-independence`](../examples/testing.dl#L43) | Keep the reference model independent of the production code it checks. | [Cases](../examples/testing.test.toml#L118) |
| [`testing/no-profile-retries`](../examples/testing.dl#L87) | Keep the nextest CI retry count at zero while allowing local retries. | [Cases](../examples/testing.test.toml#L176) |

## Security and system access

| Law | Purpose | Tests |
| --- | --- | --- |
| [`security/no-unsafe-code`](../examples/security.dl#L3) | Restrict unsafe Rust to designated platform and FFI modules. | [Cases](../examples/security.test.toml#L8) |
| [`security/no-dynamic-eval`](../examples/security.dl#L14) | Flag direct calls to `eval` and `Function`. | [Cases](../examples/security.test.toml#L34) |
| [`security/no-process-spawn`](../examples/security.dl#L24) | Route process creation through an approved runner. | [Cases](../examples/security.test.toml#L56) |
| [`security/no-raw-egress`](../examples/security.dl#L36) | Keep outbound HTTP calls in transport modules. | [Cases](../examples/security.test.toml#L87) |
| [`security/no-env-config-read`](../examples/security.dl#L48) | Read environment variables in the configuration layer. | [Cases](../examples/security.test.toml#L114) |
| [`security/no-hardcoded-secret-prefix`](../examples/security.dl#L60) | Flag string literals that resemble credentials or private key headers. | [Cases](../examples/security.test.toml#L132) |
| [`security/no-dangerous-inner-html`](../examples/security.dl#L72) | Reserve direct HTML insertion in JSX for the sanitizer module. | [Cases](../examples/security.test.toml#L152) |
| [`rust/windows-api-must-be-cfg-gated`](../examples/rust-guards.dl#L85) | Require Windows-specific Rust references to have a Windows build condition. | [Cases](../examples/rust-guards.test.toml#L221) |
| [`rust/no-owned-json-value-params`](../examples/rust-guards.dl#L98) | Prefer a typed input or borrowed JSON value to an owned `serde_json::Value` parameter. | [Cases](../examples/rust-guards.test.toml#L272) |

## Agent hooks

Use these with [Copilot CLI](agents/copilot-cli.md), [Claude Code](agents/claude-code.md)
or [Codex CLI](agents/codex-cli.md).

| Law | Purpose | Tests |
| --- | --- | --- |
| [`hooks/no-force-push`](../examples/hooks.dl#L3) | Block Git push commands with `--force` or `-f`. | [Cases](../examples/hooks.test.toml#L8) |
| [`hooks/no-destructive-rm`](../examples/hooks.dl#L18) | Block recursive removal of protected root or home paths. | [Cases](../examples/hooks.test.toml#L32) |
| [`hooks/no-bypass-verify`](../examples/hooks.dl#L56) | Block commands that skip verification with `--no-verify`. | [Cases](../examples/hooks.test.toml#L50) |
| [`hooks/no-coauthored-by-trailer`](../examples/hooks.dl#L136) | Check commit commands for co-author trailers. | [Cases](../examples/hooks.test.toml#L182) |
| [`hooks/no-protected-guard-edit`](../examples/hooks.dl#L147) | Warn when a tool targets a protected law or guard file. | [Cases](../examples/hooks.test.toml#L194) |
| [`hooks/no-secret-exfiltration`](../examples/hooks.dl#L158) | Flag network commands that reference local secret files or environment values. | [Cases](../examples/hooks.test.toml#L219) |
| [`hooks/no-raw-vcs-in-managed-repo`](../examples/hooks.dl#L170) | Require the repository wrapper for Git operations inside a marked project. | [Cases](../examples/hooks.test.toml#L243) |
| [`hooks/no-pipe-to-shell`](../examples/hooks.dl#L195) | Block commands that pipe a remote download straight into a shell. | [Cases](../examples/hooks.test.toml#L297) |
| [`hooks/no-opaque-shell-eval`](../examples/hooks.dl#L215) | Block shell evaluation, encoded shell pipelines and dynamic executable names. | [Cases](../examples/hooks.test.toml#L309) |
| [`hooks/require-tests-before-stop`](../examples/hooks.dl#L230) | Require a recorded passing test run in a session with source edits before the agent stops. | [Cases](../examples/hooks.test.toml#L321) |

## Agent instructions

| Law | Purpose | Tests |
| --- | --- | --- |
| [`skills/valid-frontmatter`](../examples/skills.dl#L6) | Check that Markdown frontmatter contains valid YAML and a closing delimiter. | [Cases](../examples/skills.test.toml#L6) |
| [`skills/required-skill-frontmatter`](../examples/skills.dl#L15) | Require a nonempty name and description in each `SKILL.md`. | [Cases](../examples/skills.test.toml#L26) |
| [`skills/valid-skill-name`](../examples/skills.dl#L38) | Check the skill name's spelling, length and relationship to the directory name. | [Cases](../examples/skills.test.toml#L39) |
| [`skills/no-dead-globs`](../examples/skills.dl#L69) | Check that guidance file patterns select files in the repository. | [Cases](../examples/skills.test.toml#L112) |
| [`skills/no-stale-doc-paths`](../examples/skills.dl#L90) | Verify repository file paths in inline code in agent instructions. | [Cases](../examples/skills.test.toml#L125) |
| [`skills/no-stale-npm-scripts`](../examples/skills.dl#L105) | Check documented `test`, `build`, `lint` and `dev` commands against the root `package.json`. | [Cases](../examples/skills.test.toml#L138) |
| [`skills/no-lockfile-contradiction`](../examples/skills.dl#L131) | Keep package manager commands consistent with a pnpm lockfile. | [Cases](../examples/skills.test.toml#L178) |
| [`skills/no-duplicate-guidance-paragraphs`](../examples/skills.dl#L146) | Find repeated instructions across guidance files. | [Cases](../examples/skills.test.toml#L191) |
| [`skills/no-indented-code-fences`](../examples/skills.dl#L164) | Keep guidance code fences indented by fewer than four spaces. | [Cases](../examples/skills.test.toml#L204) |
| [`skills/no-unchecked-normative-claims`](../examples/skills.dl#L178) | Identify mandatory wording outside advice sections for review as policy. | [Cases](../examples/skills.test.toml#L217) |

## Performance

| Law | Purpose | Tests |
| --- | --- | --- |
| [`perf/no-await-in-loop`](../examples/performance.dl#L3) | Find loops that await each iteration in sequence. | [Cases](../examples/performance.test.toml#L6) |
| [`perf/no-regex-compile-in-loop`](../examples/performance.dl#L12) | Identify regular expressions compiled inside loops. | [Cases](../examples/performance.test.toml#L28) |
| [`perf/no-blocking-io-in-loop`](../examples/performance.dl#L22) | Find synchronous I/O, process calls and sleeps inside production loops. | [Cases](../examples/performance.test.toml#L54) |
| [`perf/no-blocking-in-async`](../examples/performance.dl#L33) | Identify async functions that call blocking APIs. | [Cases](../examples/performance.test.toml#L122) |
| [`perf/no-deep-loop-nesting`](../examples/performance.dl#L45) | Find loops nested three or more levels deep. | [Cases](../examples/performance.test.toml#L141) |
| [`perf/no-linear-lookup-in-nested-loop`](../examples/performance.dl#L55) | Identify repeated array searches inside nested loops. | [Cases](../examples/performance.test.toml#L163) |
| [`perf/no-wildcard-namespace-import`](../examples/performance.dl#L66) | Find namespace imports to replace with named imports. | [Cases](../examples/performance.test.toml#L186) |
| [`perf/no-clone-in-nested-loop`](../examples/performance.dl#L75) | Find repeated Rust `clone` calls inside nested loops. | [Cases](../examples/performance.test.toml#L200) |

## Code structure

| Law | Purpose | Tests |
| --- | --- | --- |
| [`correctness/no-lint-suppression`](../examples/correctness.dl#L3) | Flag inline directives that suppress lint checks. | [Cases](../examples/correctness.test.toml#L6) |
| [`correctness/max-fn-params`](../examples/correctness.dl#L16) | Check function signatures against a parameter budget. | [Cases](../examples/correctness.test.toml#L52) |
| [`correctness/max-fn-body-lines`](../examples/correctness.dl#L26) | Check function bodies against a line budget. | [Cases](../examples/correctness.test.toml#L62) |
| [`correctness/no-explicit-unit-return`](../examples/correctness.dl#L36) | Use Rust's implicit unit return type instead of `-> ()`. | [Cases](../examples/correctness.test.toml#L76) |
| [`correctness/no-bare-json-parse`](../examples/correctness.dl#L45) | Route production `JSON.parse` calls through parser or schema modules. | [Cases](../examples/correctness.test.toml#L86) |
| [`correctness/no-production-stdout`](../examples/correctness.dl#L57) | Reserve Rust print and debug macros for the output layer or tests. | [Cases](../examples/correctness.test.toml#L111) |
| [`correctness/no-production-unwrap`](../examples/correctness.dl#L69) | Flag `.unwrap()` in production Rust code. | [Cases](../examples/correctness.test.toml#L162) |
| [`correctness/no-todo-comments`](../examples/correctness.dl#L79) | Locate unfinished work markers in source comments. | [Cases](../examples/correctness.test.toml#L188) |
| [`rust/mod-file-must-exist`](../examples/rust-guards.dl#L36) | Check that an external module declared in `lib.rs` has a matching source file. | [Cases](../examples/rust-guards.test.toml#L107) |
| [`rust/no-git-no-verify-flag`](../examples/rust-guards.dl#L25) | Detect command builders that add `--no-verify` as an argument. | [Cases](../examples/rust-guards.test.toml#L70) |
| [`rust/no-hardcoded-bypass-in-macros`](../examples/rust-guards.dl#L74) | Locate the same verification bypass in Rust string literals and macro arguments. | [Cases](../examples/rust-guards.test.toml#L170) |
| [`rust/max-dir-entries`](../examples/rust-guards.dl#L118) | Limit the combined number of direct Rust source files and subdirectories. | [Cases](../examples/rust-guards.test.toml#L316) |
| [`render/explicit-inputs`](../examples/correctness.dl#L89) | Keep `Date.now()` and `Math.random()` calls out of the TypeScript renderer. | [Cases](../examples/correctness.test.toml#L207) |
| [`correctness/no-zip-files`](../examples/correctness.dl#L103) | Keep `.zip` files out of the source tree. | [Cases](../examples/correctness.test.toml#L228) |

## Unused code

These source-only checks apply to Rust, TypeScript and JavaScript, C, C++, C# and Scala.
An exported function is not a candidate, but its locals and statements are.
Use a workspace scan for private declarations. A targeted scan cannot establish
that a caller is absent. Ambiguous references can keep extra declarations live.
Review findings before removing code: an unread value can have an initializer with side effects.

The pack uses the existing parsers. It does not expand macros, run a build, or
resolve types. A body with incomplete evidence, for example a Rust macro statement
or a C++ local with static storage, does not produce local or flow warnings.
This does not disable checks in other bodies. A script global with unknown
visibility is not a private declaration. The laws treat `Reflect`, `GetMethod`
and `getDeclaredMethod` as possible uses of methods in the same source file.
They cannot identify every runtime lookup or generated caller.

| Law | Purpose | Tests |
| --- | --- | --- |
| [`dead-code/unused-binding`](../examples/dead-code.dl#L3) | Find local bindings with no read or escape. | [Cases](../examples/dead-code.test.toml#L6) |
| [`dead-code/unreachable-statement`](../examples/dead-code.dl#L13) | Find statements with no path from body entry. | [Cases](../examples/dead-code.test.toml#L34) |
| [`dead-code/unread-write`](../examples/dead-code.dl#L31) | Find values that no path reads before replacement or exit. | [Cases](../examples/dead-code.test.toml#L55) |
| [`dead-code/unused-private-fn`](../examples/dead-code.dl#L57) | Find unreferenced private functions and methods. | [Cases](../examples/dead-code.test.toml#L76) |
| [`dead-code/unused-private-type`](../examples/dead-code.dl#L73) | Find unreferenced private types. | [Cases](../examples/dead-code.test.toml#L133) |
| [`dead-code/unreachable-helper`](../examples/dead-code.dl#L83) | Find private groups with references but no path from a possible entry point. | [Cases](../examples/dead-code.test.toml#L154) |

## Documentation

| Law | Purpose | Tests |
| --- | --- | --- |
| [`skills/no-broken-links`](../examples/skills.dl#L59) | Check that local Markdown links and file includes resolve to repository files. | [Cases](../examples/skills.test.toml#L84) |
| [`docs/no-placeholder-markers`](../examples/docs.dl#L43) | Locate unfinished placeholders in documentation. | [Cases](../examples/docs.test.toml#L121) |
| [`docs/no-marketing-cliches`](../examples/docs.dl#L13) | Flag stock marketing phrases in technical text. | [Cases](../examples/docs.test.toml#L31) |
| [`docs/no-emoji-in-copy`](../examples/docs.dl#L3) | Check a plain-text style that excludes emoji. | [Cases](../examples/docs.test.toml#L8) |
| [`docs/no-em-dash-in-prose`](../examples/docs.dl#L23) | Flag em dashes in prose. | [Cases](../examples/docs.test.toml#L54) |
| [`docs/no-semicolon-in-prose`](../examples/docs.dl#L33) | Flag semicolons in prose. | [Cases](../examples/docs.test.toml#L74) |
