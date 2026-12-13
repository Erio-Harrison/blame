//! libssl files that have their probes for every process that runs them.
//!
//! Without `--pid` every server on the machine is followed, and a shared
//! library's probes are put on the file itself: the kernel then has them in
//! each process that maps it, from the moment it does. The files are kept
//! here, so that the next process found to use one attaches nothing.

use std::{
    collections::HashSet,
    os::unix::fs::MetadataExt as _,
    path::Path,
    sync::{
        LazyLock, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

static EVERYWHERE: AtomicBool = AtomicBool::new(false);
static FILES: LazyLock<Mutex<HashSet<(u64, u64)>>> = LazyLock::new(Mutex::default);

/// Whether shared libraries are probed in every process (`true`), or only
/// in the processes named (`--pid`).
pub fn set_everywhere(everywhere: bool) {
    EVERYWHERE.store(everywhere, Ordering::Relaxed);
}

pub fn everywhere() -> bool {
    EVERYWHERE.load(Ordering::Relaxed)
}

fn file_id(file: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(file).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Whether `file` has its probes already.
pub fn has_probes(file: &Path) -> bool {
    file_id(file).is_some_and(|id| {
        FILES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&id)
    })
}

/// `file` has just been given its probes, all of them.
pub fn got_probes(file: &Path) {
    if let Some(id) = file_id(file) {
        FILES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_has_its_probes_once_it_was_given_them() {
        let dir = std::env::temp_dir().join(format!("blame-shared-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();
        assert!(!has_probes(&a));
        got_probes(&a);
        assert!(has_probes(&a));
        // Another name for the same file is the same file; another file is not.
        let link = dir.join("a2");
        std::fs::hard_link(&a, &link).unwrap();
        assert!(has_probes(&link));
        assert!(!has_probes(&b));
        assert!(!has_probes(&dir.join("missing")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
