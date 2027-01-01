use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

#[derive(Default)]
struct Changes {
    paths: BTreeMap<PathBuf, PathChange>,
    error: Option<String>,
}

enum PathChange {
    Probe,
    RenamedAway,
}

pub type PolicyEntries<T> = BTreeMap<PathBuf, Result<T, String>>;

pub struct PolicyDirectory<T> {
    _watcher: RecommendedWatcher,
    changes: Arc<Mutex<Changes>>,
    root: PathBuf,
    include_config: bool,
    initialized: bool,
    entries: PolicyEntries<T>,
}

impl<T> PolicyDirectory<T> {
    pub fn open(root: &Path, include_config: bool) -> Result<Self, String> {
        let root = root.canonicalize().map_err(|err| path_error(root, err))?;
        if !root.is_dir() {
            return Err(format!("expected a policy directory: {}", root.display()));
        }
        let changes = Arc::new(Mutex::new(Changes::default()));
        let mut watcher = notify::recommended_watcher({
            let root = root.clone();
            let changes = Arc::clone(&changes);
            move |event| {
                if let Ok(mut changes) = changes.lock() {
                    note_change(&root, include_config, &mut changes, event);
                }
            }
        })
        .map_err(|err| path_error(&root, err))?;
        watcher
            .watch(&root, RecursiveMode::NonRecursive)
            .map_err(|err| path_error(&root, err))?;
        Ok(Self {
            _watcher: watcher,
            changes,
            root,
            include_config,
            initialized: false,
            entries: BTreeMap::new(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return a new policy snapshot only after the initial load or a watch event.
    pub fn refresh(
        &mut self,
        mut load: impl FnMut(&Path) -> Result<T, String>,
    ) -> Option<Result<&PolicyEntries<T>, String>> {
        let mut paths = {
            let mut changes = match self.changes.lock() {
                Ok(changes) => changes,
                Err(err) => return Some(Err(err.to_string())),
            };
            if let Some(error) = &changes.error {
                return Some(Err(error.clone()));
            }
            std::mem::take(&mut changes.paths)
        };
        if !self.initialized {
            match initial_paths(&self.root, self.include_config) {
                Ok(initial) => {
                    paths = initial
                        .into_iter()
                        .map(|path| (path, PathChange::Probe))
                        .collect();
                }
                Err(err) => {
                    let err = format!("{err}; restart the worker");
                    if let Ok(mut changes) = self.changes.lock() {
                        changes.error = Some(err.clone());
                    }
                    return Some(Err(err));
                }
            }
            self.initialized = true;
        } else if paths.is_empty() {
            return None;
        }

        for (path, change) in paths {
            if matches!(change, PathChange::RenamedAway) {
                self.entries.remove(&path);
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_file() => {
                    self.entries.insert(path.clone(), load(&path));
                }
                Ok(_) => {
                    self.entries.remove(&path);
                    if self.include_config && is_config(&path) {
                        self.entries.insert(
                            path.clone(),
                            Err(format!(
                                "expected a regular config file: {}",
                                path.display()
                            )),
                        );
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    self.entries.remove(&path);
                }
                Err(err) => {
                    self.entries
                        .insert(path.clone(), Err(path_error(&path, err)));
                }
            }
        }
        Some(Ok(&self.entries))
    }
}

pub fn is_config(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        if cfg!(windows) {
            name.eq_ignore_ascii_case("lawgiver.toml")
        } else {
            name == "lawgiver.toml"
        }
    })
}

fn is_policy(path: &Path, include_config: bool) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dl"))
        || (include_config && is_config(path))
}

fn initial_paths(root: &Path, include_config: bool) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(root).map_err(|err| path_error(root, err))? {
        let path = entry.map_err(|err| path_error(root, err))?.path();
        if is_policy(&path, include_config) {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn note_change(
    root: &Path,
    include_config: bool,
    changes: &mut Changes,
    event: notify::Result<Event>,
) {
    let event = match event {
        Ok(event) if !event.need_rescan() => event,
        Ok(_) => {
            changes.error = Some("policy watcher lost events; restart the worker".into());
            return;
        }
        Err(err) => {
            changes.error = Some(format!("policy watcher failed; restart the worker: {err}"));
            return;
        }
    };
    if matches!(
        event.kind,
        EventKind::Access(_) | EventKind::Modify(ModifyKind::Metadata(_))
    ) {
        return;
    }
    for (index, path) in event.paths.into_iter().enumerate() {
        if path == root
            && matches!(
                event.kind,
                EventKind::Remove(_)
                    | EventKind::Modify(ModifyKind::Name(
                        RenameMode::From | RenameMode::Any | RenameMode::Both
                    ))
            )
        {
            changes.error =
                Some("policy directory was removed or moved; restart the worker".into());
        } else if path.parent() == Some(root) && is_policy(&path, include_config) {
            // Probing the old name after a case-only rename can find the new file.
            let change = match event.kind {
                EventKind::Modify(ModifyKind::Name(RenameMode::From)) => PathChange::RenamedAway,
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if index == 0 => {
                    PathChange::RenamedAway
                }
                _ => PathChange::Probe,
            };
            changes.paths.insert(path, change);
        }
    }
}

fn path_error(path: &Path, err: impl std::fmt::Display) -> String {
    format!("{}: {err}", path.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{AccessKind, DataChange, Flag};

    #[test]
    fn loads_only_reported_policy_files_on_demand() {
        let temp = tempfile::tempdir().unwrap();
        for name in ["alpha.dl", "beta.dl", "lawgiver.toml", "neighbor.md"] {
            fs::write(temp.path().join(name), name).unwrap();
        }
        let mut policy = PolicyDirectory::open(temp.path(), false).unwrap();
        let mut reads = Vec::new();
        let initial = policy
            .refresh(|path| {
                reads.push(path.file_name().unwrap().to_owned());
                fs::read_to_string(path).map_err(|e| e.to_string())
            })
            .unwrap()
            .unwrap();
        assert_eq!(initial.len(), 2);
        assert_eq!(reads, ["alpha.dl", "beta.dl"]);
        let alpha = policy.root.join("alpha.dl");
        let beta = policy.root.join("beta.dl");
        let unused = [
            Event::new(EventKind::Access(AccessKind::Read)).add_path(alpha.clone()),
            Event::new(EventKind::Any).add_path(policy.root.join("neighbor.md")),
            Event::new(EventKind::Any).add_path(policy.root.join("lawgiver.toml")),
            Event::new(EventKind::Any).add_path(policy.root.join("nested").join("other.dl")),
        ];
        {
            let mut changes = policy.changes.lock().unwrap();
            for event in unused {
                note_change(&policy.root, false, &mut changes, Ok(event));
            }
        }
        assert!(policy
            .refresh(|_| panic!("unchanged policy was read"))
            .is_none());
        {
            let mut changes = policy.changes.lock().unwrap();
            changes.paths.insert(alpha.clone(), PathChange::Probe);
            note_change(
                &policy.root,
                false,
                &mut changes,
                Ok(
                    Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Content)))
                        .add_path(alpha.clone()),
                ),
            );
        }
        let reloaded = policy
            .refresh(|path| {
                reads.push(path.file_name().unwrap().to_owned());
                Ok("updated".into())
            })
            .unwrap()
            .unwrap();
        assert_eq!(reads, ["alpha.dl", "beta.dl", "alpha.dl"]);
        assert_eq!(reloaded[&alpha].as_deref(), Ok("updated"));
        assert_eq!(reloaded[&beta].as_deref(), Ok("beta.dl"));
    }

    #[test]
    fn lost_notifications_require_restart_without_rereading_policy() {
        let temp = tempfile::tempdir().unwrap();
        let mut policy = PolicyDirectory::<String>::open(temp.path(), true).unwrap();
        {
            let mut changes = policy.changes.lock().unwrap();
            note_change(
                &policy.root,
                true,
                &mut changes,
                Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan)),
            );
        }
        assert_eq!(
            policy.refresh(|_| panic!("policy was read after watch loss")),
            Some(Err("policy watcher lost events; restart the worker".into()))
        );
    }
}
