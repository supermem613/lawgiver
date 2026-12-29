# Extending Languages

Lawgiver supports additional languages and file formats through external process extractors configured in `lawgiver.toml` or native Rust `Extractor` implementations compiled into the binary.

## External Process Extractors

Any script or binary that reads file source from `stdin` and writes JSON facts to `stdout` can act as a Lawgiver extractor.

### Protocol

1. Lawgiver invokes `<command...> <rel_path>` with working directory set to the repository root (`-C`), UTF-8 file contents on `stdin`, concurrent stdout/stderr draining, and a 30-second per-file timeout.
2. The command exits `0` and writes a JSON array of fact objects to `stdout`:

```json
[
  { "relation": "def", "args": ["scripts/deploy.py", 12, 1, "run_deploy"] },
  { "relation": "call", "args": ["scripts/deploy.py", 18, 5, "subprocess.run", false] },
  { "relation": "import", "args": ["scripts/deploy.py", "subprocess"] }
]
```

3. Lawgiver inserts `file(<rel_path>, <language>)` if the output omits it, caches the resulting `FileFacts` in `~/.lawgiver/cache/<repo_hash>/` keyed by `(content_hash, extractor_id, version, rel_path)`, and merges them into the workspace `FactDatabase`.

### Configuration in `lawgiver.toml`

```toml
[extractors.python-ast]
language = "python"
version = "1"
extensions = ["py"]
command = ["python", "tools/extract_python_facts.py"]
```

Bumping `version` invalidates cached facts for that extractor without running `lawgiver clean`.

Declare custom relation names in `emits`, for example `emits = ["file", "call", "decorator"]`. The loader checks built-in argument counts against the catalog. For a custom relation, `emits` declares only the name, so the loader checks that each use in a law has the same argument count. Reading a declaration does not run the command.

Repository-defined `[extractors.*]` commands are skipped by default for safety when inspecting untrusted repositories. Pass `-X` to `lawgiver enforce` or `lawgiver doctor` to trust repository extractors, or declare the matching extractor in `~/.lawgiver/lawgiver.toml`.

Canonical Datalog laws (`core/no-import-cycles`, `core/no-lint-suppression`, and custom `.dl` laws querying `call`, `def`, `import`, `suppression`, or `ignored_test`) apply to the new language without changes. External extractors also work inside `lawgiver test`, and laws tagged with `@lang <language>` infer a default virtual filename from the extractor's first declared extension when a test case omits `file`.

## Native Rust Extractors

For high-volume languages where process-spawn overhead matters, implement the `lawgiver_core::extractor::Extractor` trait in `crates/lawgiver-extract`:

```rust
pub trait Extractor: Send + Sync {
    fn id(&self) -> &str;
    fn version(&self) -> &str;
    fn language(&self) -> &str;
    fn extensions(&self) -> &[String];
    fn matches_path(&self, rel_path: &str) -> bool { /* default extension match */ }
    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError>;
}
```

Push each fact with `facts.push(relation, || row)`. The sink builds the row only when an active law needs that relation, so extractors need no filter of their own. Return before an expensive parse when `facts.wants_beyond(self.emits(), &[...])` is false. The second argument lists the relations that need no parse.

Register the new extractor inside `ExtractorRegistry::with_builtins` in `crates/lawgiver-extract/src/lib.rs`. Reuse canonical relations from `lawgiver_core::facts` when the columns and meaning match. Name new facts for the structure they describe. Do not prefix a name with its producer. Keep syntax terms such as `jsx_attr` when they identify the structure. Record coverage in the catalog and the extractor's `emits()` list. Run `lawgiver schema -r` to check it.

Native extractors run inside the `rayon` thread pool without spawning external processes.
