use std::path::Path;

use lawgiver_cli::args::{GlobalOpts, HookOpts};
use lawgiver_cli::commands::hook::HookWorker;
use lawgiver_laws::config::LawgiverConfig;
use lawgiver_laws::dedup::LoadedLaw;
use lawgiver_laws::loader::{assemble_hook_policy, read_hook_law_file, LoadedWorkspaceLaws};
use lawgiver_policy_watch::{is_config, PolicyDirectory, PolicyEntries};

enum Input {
    Config(Box<LawgiverConfig>),
    Laws(Vec<LoadedLaw>),
}

pub fn worker(opts: &HookOpts, global: &GlobalOpts, cwd: &Path) -> Result<HookWorker, String> {
    let mut policy = PolicyDirectory::open(&cwd.join(&opts.policy_dir), true)?;
    let root = policy.root().to_owned();
    let filters = opts.laws.clone();
    Ok(HookWorker::with_policy_updates(opts, global, move || {
        policy
            .refresh(read_input)
            .map(|updated| updated.and_then(|entries| assemble(&root, entries, &filters)))
    }))
}

fn read_input(path: &Path) -> Result<Input, String> {
    if is_config(path) {
        LawgiverConfig::load_from_file(path)
            .map(|config| Input::Config(Box::new(config)))
            .map_err(|err| err.to_string())
    } else {
        read_hook_law_file(path)
            .map(Input::Laws)
            .map_err(|err| err.to_string())
    }
}

fn assemble(
    root: &Path,
    entries: &PolicyEntries<Input>,
    filters: &[String],
) -> Result<LoadedWorkspaceLaws, String> {
    let mut config = None;
    let mut laws = Vec::new();
    for input in entries.values() {
        match input.as_ref().map_err(Clone::clone)? {
            Input::Config(value) => config = Some(value.as_ref().clone()),
            Input::Laws(value) => laws.extend(value.iter().cloned()),
        }
    }
    assemble_hook_policy(root, config.unwrap_or_default(), laws, filters)
        .map_err(|err| err.to_string())
}
