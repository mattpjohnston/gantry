#![no_main]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use gantry_vm::{
    WorkspaceOptions, compute_host_diff, extract_workspace_confined, pack_workspace_tar,
};
use libfuzzer_sys::fuzz_target;

fn assert_extracted_invariants(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir);
        assert!(
            entries.is_ok(),
            "failed to read extracted directory {}: {entries:?}",
            dir.display()
        );
        let Ok(entries) = entries else {
            return;
        };
        for entry in entries {
            assert!(
                entry.is_ok(),
                "failed to inspect directory entry in {}: {entry:?}",
                dir.display()
            );
            let Ok(entry) = entry else {
                continue;
            };
            let name = entry.file_name();
            let name_bytes = name.as_encoded_bytes();
            assert!(
                !name_bytes.eq_ignore_ascii_case(b".git"),
                "excluded .git entry was extracted: {}",
                entry.path().display()
            );
            assert!(
                !name_bytes.eq_ignore_ascii_case(b".mcp.json"),
                "excluded .mcp.json entry was extracted: {}",
                entry.path().display()
            );

            let path = entry.path();
            let meta = fs::symlink_metadata(&path);
            assert!(
                meta.is_ok(),
                "failed to stat extracted path {}: {meta:?}",
                path.display()
            );
            let Ok(meta) = meta else {
                continue;
            };
            let file_type = meta.file_type();
            assert!(
                !file_type.is_symlink(),
                "symlink escaped confined extraction: {}",
                path.display()
            );
            assert!(
                file_type.is_file() || file_type.is_dir(),
                "special file escaped confined extraction: {}",
                path.display()
            );
            #[cfg(unix)]
            {
                let mode = meta.permissions().mode();
                assert_eq!(
                    mode & 0o6000,
                    0,
                    "setuid/setgid bit leaked in mode {mode:#o} on {}",
                    path.display()
                );
            }
            if file_type.is_dir() {
                stack.push(path);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(dst) = tempfile::tempdir() else {
        return;
    };
    let opts = WorkspaceOptions {
        max_bytes: 256 * 1024,
        max_entries: 128,
        diff_timeout: Duration::from_millis(50),
        compare_modes: true,
        cancelled: None,
    };

    if extract_workspace_confined(data, dst.path(), opts).is_ok() {
        assert_extracted_invariants(dst.path());
        let _ = pack_workspace_tar(dst.path(), opts);
        if let Ok(baseline) = tempfile::tempdir() {
            let _ = compute_host_diff(baseline.path(), dst.path(), opts);
        }
    } else if let Ok(entries) = fs::read_dir(dst.path()) {
        assert_eq!(entries.count(), 0, "rejected archive left extracted files");
    }
});
