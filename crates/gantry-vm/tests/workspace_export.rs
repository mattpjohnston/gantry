use gantry_vm::{
    WorkspaceOptions, compute_host_diff, extract_workspace_confined, pack_workspace_tar,
};
use std::{
    fs, io,
    path::PathBuf,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};
use tar::{Archive, Builder, EntryType, Header};
use tempfile::tempdir;

type Result<T = ()> = io::Result<T>;
type Member<'a> = (&'a str, EntryType, u32, &'a [u8]);

fn file(name: &str) -> Member<'_> {
    (name, EntryType::Regular, 0o644, b"contents")
}

fn dir(name: &str) -> Member<'_> {
    (name, EntryType::Directory, 0o755, b"")
}

fn archive(members: &[Member<'_>]) -> Result<Vec<u8>> {
    let mut tar = Builder::new(Vec::new());
    for &(name, kind, mode, data) in members {
        let mut header = Header::new_gnu();
        // Preserve invalid paths and trailing slashes verbatim for the reader.
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_size(data.len() as u64);
        header.set_cksum();
        tar.append(&header, data)?;
    }
    tar.into_inner()
}

fn options() -> WorkspaceOptions<'static> {
    WorkspaceOptions::default()
}

#[test]
fn sorted_round_trip_omits_host_metadata() -> Result {
    let src = tempdir()?;
    let dest = tempdir()?;
    let long = "z".repeat(150);
    fs::create_dir_all(src.path().join("nested/.git"))?;
    fs::create_dir(src.path().join("empty"))?;
    fs::write(src.path().join(&long), [0, 1, 255])?;
    for path in [
        ".git",
        ".mcp.json",
        "nested/.git/config",
        "nested/.mcp.json",
    ] {
        fs::write(src.path().join(path), "private")?;
    }
    fs::write(src.path().join("nested/text"), "hello")?;
    let tar = pack_workspace_tar(src.path(), options())?;
    let paths: Vec<_> = Archive::new(tar.as_slice())
        .entries()?
        .map(|entry| Ok(entry?.path()?.into_owned()))
        .collect::<Result<_>>()?;
    assert_eq!(
        paths,
        ["empty", "nested", "nested/text", &long].map(PathBuf::from)
    );
    extract_workspace_confined(&tar, dest.path(), options())?;
    assert_eq!(fs::read(dest.path().join(long))?, [0, 1, 255]);
    assert_eq!(fs::read(dest.path().join("nested/text"))?, b"hello");
    assert!(dest.path().join("empty").is_dir());
    assert_eq!(pack_workspace_tar(dest.path(), options())?, tar);
    assert_eq!(compute_host_diff(src.path(), dest.path(), options())?, "");
    Ok(())
}

#[test]
fn guest_metadata_is_discarded_before_creating_parents() -> Result {
    let dest = tempdir()?;
    let tar = archive(&[
        dir("./.git/"),
        file(".git/config"),
        file(".mcp.json"),
        file("a/.git"),
        file("a/.GIT/config"),
        file("b/.Mcp.Json"),
        file("b/.git/objects/x"),
        file("c/.mcp.json"),
        file("d/.mcp.json/hidden"),
        file(".gitignore"),
    ])?;
    extract_workspace_confined(&tar, dest.path(), options())?;
    assert_eq!(fs::read_dir(dest.path())?.count(), 1);
    assert!(dest.path().join(".gitignore").is_file());
    Ok(())
}

#[test]
fn rejects_unsafe_paths_modes_and_types() -> Result {
    let dest = tempdir()?;
    for member in [
        file("../outside"),
        file("a/../outside"),
        file("/absolute"),
        file("C:\\absolute"),
        file("link/"),
        file("link/."),
        file("."),
        file(""),
        ("x", EntryType::Regular, 0o4755, b""),
        ("x", EntryType::Directory, 0o2755, b""),
        ("x", EntryType::Link, 0o644, b""),
        ("x", EntryType::Symlink, 0o644, b""),
        ("x", EntryType::Fifo, 0o644, b""),
        ("x", EntryType::Block, 0o644, b""),
        ("x", EntryType::Char, 0o644, b""),
        ("x", EntryType::new(b's'), 0o644, b""),
    ] {
        let tar = archive(&[file("early"), member])?;
        assert!(
            extract_workspace_confined(&tar, dest.path(), options()).is_err(),
            "{member:?}"
        );
        assert_eq!(fs::read_dir(dest.path())?.count(), 0);
    }
    Ok(())
}

#[test]
fn bounds_extensions_and_rejects_size_overrides_and_hidden_members() -> Result {
    let dest = tempdir()?;
    let huge = format!("65537 comment={}\n", "a".repeat(65522));
    let long = format!("a{}b", "/".repeat(4095));
    for (kind, data) in [
        (EntryType::GNULongName, huge.as_bytes()),
        (EntryType::XHeader, huge.as_bytes()),
        (EntryType::GNULongName, long.as_bytes()),
        (EntryType::XHeader, b"10 size=0\n"),
        (EntryType::XHeader, b"13 path=../x\n"),
    ] {
        let tar = archive(&[("ext", kind, 0o644, data), file("payload")])?;
        assert!(extract_workspace_confined(&tar, dest.path(), options()).is_err());
    }
    let pax = archive(&[
        ("ext", EntryType::XHeader, 0o644, b"13 path=safe\n"),
        file("payload"),
    ])?;
    let valid = tempdir()?;
    extract_workspace_confined(&pax, valid.path(), options())?;
    assert_eq!(fs::read(valid.path().join("safe"))?, b"contents");
    let mut tar = archive(&[file("payload")])?;
    assert!(extract_workspace_confined(&tar[..tar.len() - 512], dest.path(), options()).is_err());
    tar.extend(archive(&[file("hidden")])?);
    assert!(extract_workspace_confined(&tar, dest.path(), options()).is_err());
    assert_eq!(fs::read_dir(dest.path())?.count(), 0);
    Ok(())
}

#[test]
fn counts_created_ancestors_once_in_either_order() -> Result {
    let limits = WorkspaceOptions {
        max_entries: 3,
        ..options()
    };
    for members in [
        vec![file("a/b/c")],
        vec![dir("a"), dir("a/b"), file("a/b/c")],
        vec![file("a/b/c"), dir("a/b"), dir("a")],
    ] {
        let dest = tempdir()?;
        extract_workspace_confined(&archive(&members)?, dest.path(), limits)?;
        assert!(dest.path().join("a/b/c").is_file());
    }
    let dest = tempdir()?;
    let tar = archive(&[file("a/b/c/d")])?;
    assert!(extract_workspace_confined(&tar, dest.path(), limits).is_err());
    assert_eq!(fs::read_dir(dest.path())?.count(), 0);
    Ok(())
}

#[test]
fn collision_rolls_back_only_this_extraction() -> Result {
    let dest = tempdir()?;
    fs::create_dir(dest.path().join("old"))?;
    fs::write(dest.path().join("old/keep"), "original")?;
    let tar = archive(&[file("old/new/deep"), file("new"), file("old/keep")])?;
    assert!(extract_workspace_confined(&tar, dest.path(), options()).is_err());
    assert_eq!(fs::read(dest.path().join("old/keep"))?, b"original");
    assert!(!dest.path().join("old/new").exists());
    assert!(!dest.path().join("new").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn never_follows_link_roots_or_members_or_opens_special_files() -> Result {
    use std::os::unix::fs::symlink;
    let dest = tempdir()?;
    let other = tempdir()?;
    let link = dest.path().join("link");
    symlink(other.path(), &link)?;
    let tar = archive(&[file("out")])?;
    for root in [link.join(""), link.join(".")] {
        assert!(extract_workspace_confined(&tar, &root, options()).is_err());
        assert!(pack_workspace_tar(&root, options()).is_err());
        assert!(compute_host_diff(other.path(), &root, options()).is_err());
    }
    for member in [dir("link/"), dir("link/."), file("link/out"), file("link")] {
        assert!(extract_workspace_confined(&archive(&[member])?, dest.path(), options()).is_err());
        assert!(link.is_symlink());
    }
    assert_eq!(fs::read_dir(other.path())?.count(), 0);
    assert!(pack_workspace_tar(dest.path(), options()).is_err());
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        other.path().join("pipe"),
        rustix::fs::Mode::RUSR,
    )?;
    assert!(pack_workspace_tar(other.path(), options()).is_err());
    assert!(compute_host_diff(other.path(), other.path(), options()).is_err());
    Ok(())
}

#[test]
fn honours_cancellation_and_limits_including_tar_padding() -> Result {
    let src = tempdir()?;
    let dest = tempdir()?;
    fs::write(src.path().join("text"), "hello")?;
    let tar = pack_workspace_tar(src.path(), options())?;
    let cancelled = AtomicBool::new(true);
    for limits in [
        WorkspaceOptions {
            max_entries: 0,
            ..options()
        },
        WorkspaceOptions {
            max_bytes: tar.len() - 1,
            ..options()
        },
        WorkspaceOptions {
            cancelled: Some(&cancelled),
            ..options()
        },
    ] {
        assert!(pack_workspace_tar(src.path(), limits).is_err());
        assert!(extract_workspace_confined(&tar, dest.path(), limits).is_err());
    }
    let limits = WorkspaceOptions {
        max_bytes: 5,
        ..options()
    };
    assert!(compute_host_diff(src.path(), dest.path(), limits).is_err());
    assert_eq!(fs::read_dir(dest.path())?.count(), 0);
    Ok(())
}

fn git_apply_stat_summary(diff: &str) -> Result<String> {
    // Run outside the repo root so `git apply` does not filter paths to `crates/gantry-vm/`.
    let tmp = tempdir()?;
    let mut child = std::process::Command::new("git")
        .args(["apply", "--stat", "--summary"])
        .current_dir(tmp.path())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env("GIT_CEILING_DIRECTORIES", tmp.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        io::Write::write_all(&mut stdin, diff.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "git apply --stat --summary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

#[test]
fn unified_diff_has_sorted_labels_and_no_binary_data() -> Result {
    let old = tempdir()?;
    let new = tempdir()?;
    fs::write(old.path().join("removed"), "gone\n")?;
    fs::write(old.path().join("edit"), "before\n")?;
    fs::write(new.path().join("edit"), "after\n")?;
    fs::write(new.path().join("added"), "here\n")?;
    fs::write(new.path().join("empty"), "")?;
    fs::write(new.path().join("return"), "secret\rvisible")?;
    fs::write(old.path().join("binary"), b"\xffprivate")?;
    fs::write(new.path().join("binary"), b"\0private")?;
    let diff = compute_host_diff(old.path(), new.path(), options())?;
    assert_eq!(diff, compute_host_diff(old.path(), new.path(), options())?);
    assert_eq!(
        diff,
        "\
diff --git a/added b/added
new file mode 100644
--- /dev/null
+++ b/added
@@ -0,0 +1 @@
+here
diff --git a/binary b/binary
--- a/binary
+++ b/binary
Binary files a/binary and b/binary differ
diff --git a/edit b/edit
--- a/edit
+++ b/edit
@@ -1 +1 @@
-before
+after
diff --git a/empty b/empty
new file mode 100644
--- /dev/null
+++ b/empty
diff --git a/removed b/removed
deleted file mode 100644
--- a/removed
+++ /dev/null
@@ -1 +0,0 @@
-gone
diff --git a/return b/return
new file mode 100644
--- /dev/null
+++ b/return
Binary files /dev/null and b/return differ
"
    );
    let summary = git_apply_stat_summary(&diff)?;
    assert!(summary.contains("delete mode 100644 removed"), "{summary}");
    assert!(!summary.contains("dev/null"), "{summary}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn extraction_ensures_owner_rw_and_strips_sticky_bit() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let baseline = tempdir()?;
    let dest = tempdir()?;
    let tar = archive(&[
        ("locked", EntryType::Regular, 0o000, b"hidden\n"),
        ("readonly", EntryType::Regular, 0o444, b"read\n"),
        ("sticky", EntryType::Regular, 0o1755, b"exec\n"),
    ])?;
    extract_workspace_confined(&tar, dest.path(), options())?;

    let mode = |name: &str| -> Result<u32> {
        Ok(fs::metadata(dest.path().join(name))?.permissions().mode() & 0o7777)
    };
    assert_eq!(mode("locked")? & 0o600, 0o600);
    assert_eq!(mode("readonly")? & 0o600, 0o600);
    let sticky = mode("sticky")?;
    assert_eq!(sticky & 0o7000, 0);
    assert_eq!(sticky & 0o100, 0o100);

    fs::write(baseline.path().join("locked"), b"hidden\n")?;
    fs::write(baseline.path().join("readonly"), b"read\n")?;
    fs::write(baseline.path().join("sticky"), b"exec\n")?;
    fs::set_permissions(
        baseline.path().join("readonly"),
        fs::Permissions::from_mode(0o444),
    )?;
    fs::set_permissions(
        baseline.path().join("sticky"),
        fs::Permissions::from_mode(0o755),
    )?;
    assert_eq!(
        compute_host_diff(baseline.path(), dest.path(), options())?,
        ""
    );
    Ok(())
}

#[test]
fn rejects_pax_sparse_expansion_headers() -> Result {
    let dest = tempdir()?;
    for (record, expected_key) in [
        (
            b"22 GNU.sparse.major=1\n".as_slice(),
            b"GNU.sparse.major".as_slice(),
        ),
        (
            b"28 GNU.sparse.realsize=9999\n".as_slice(),
            b"GNU.sparse.realsize".as_slice(),
        ),
    ] {
        // Prove the fixture parses as a valid PAX record before testing sparse-key rejection.
        let mut parsed = tar::PaxExtensions::new(record);
        let first = parsed
            .next()
            .ok_or_else(|| io::Error::other("missing PAX record"))??;
        assert_eq!(first.key_bytes(), expected_key);
        assert!(parsed.next().is_none());

        let tar = archive(&[("ext", EntryType::XHeader, 0o644, record), file("payload")])?;
        assert!(extract_workspace_confined(&tar, dest.path(), options()).is_err());
        assert_eq!(fs::read_dir(dest.path())?.count(), 0);
    }
    Ok(())
}

#[test]
fn diff_timeout_bounds_large_line_diffs() -> Result {
    let old = tempdir()?;
    let new = tempdir()?;
    let mut left = String::new();
    let mut right = String::new();
    for i in 0..4000 {
        use std::fmt::Write;
        let _ = writeln!(left, "old line {i}");
        let _ = writeln!(right, "new line {}", 4000 - i);
    }
    fs::write(old.path().join("big.txt"), left)?;
    fs::write(new.path().join("big.txt"), right)?;
    let limits = WorkspaceOptions {
        diff_timeout: Duration::ZERO,
        ..options()
    };
    let start = Instant::now();
    let diff = compute_host_diff(old.path(), new.path(), limits)?;
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(
        diff.starts_with("diff --git a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n"),
        "{diff:.200}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unified_diff_reports_executable_mode_changes_only() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let old = tempdir()?;
    let new = tempdir()?;
    let write_with_mode = |dir: &std::path::Path, name: &str, data: &[u8], mode: u32| -> Result {
        let path = dir.join(name);
        fs::write(&path, data)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))
    };

    write_with_mode(old.path(), "a.sh", b"#!/bin/sh\n", 0o644)?;
    write_with_mode(new.path(), "a.sh", b"#!/bin/sh\n", 0o755)?;
    write_with_mode(old.path(), "b.txt", b"old\n", 0o644)?;
    write_with_mode(new.path(), "b.txt", b"new\n", 0o644)?;
    write_with_mode(old.path(), "bin", b"\0old", 0o644)?;
    write_with_mode(new.path(), "bin", b"\0old", 0o755)?;
    write_with_mode(old.path(), "both.sh", b"a\n", 0o644)?;
    write_with_mode(new.path(), "both.sh", b"b\n", 0o755)?;
    write_with_mode(old.path(), "perms.txt", b"same\n", 0o444)?;
    write_with_mode(new.path(), "perms.txt", b"same\n", 0o644)?;

    let diff = compute_host_diff(old.path(), new.path(), options())?;
    assert_eq!(
        diff,
        "\
diff --git a/a.sh b/a.sh
old mode 100644
new mode 100755
diff --git a/b.txt b/b.txt
--- a/b.txt
+++ b/b.txt
@@ -1 +1 @@
-old
+new
diff --git a/bin b/bin
old mode 100644
new mode 100755
diff --git a/both.sh b/both.sh
old mode 100644
new mode 100755
--- a/both.sh
+++ b/both.sh
@@ -1 +1 @@
-a
+b
"
    );

    // Verify `a.sh`'s mode-only change is not misattributed to the following content-only `b.txt`.
    let summary = git_apply_stat_summary(&diff)?;
    assert!(
        summary.contains("mode change 100644 => 100755 a.sh"),
        "{summary}"
    );
    assert!(summary.contains("b.txt"), "{summary}");
    assert!(
        summary.contains("mode change 100644 => 100755 bin"),
        "{summary}"
    );
    assert!(
        summary.contains("mode change 100644 => 100755 both.sh"),
        "{summary}"
    );
    assert!(
        !summary.contains("mode change 100644 => 100755 b.txt"),
        "{summary}"
    );

    // When `compare_modes` is false (e.g., Windows guests), mode-only changes are omitted.
    let no_modes = WorkspaceOptions {
        compare_modes: false,
        ..options()
    };
    assert_eq!(
        compute_host_diff(old.path(), new.path(), no_modes)?,
        "\
diff --git a/b.txt b/b.txt
--- a/b.txt
+++ b/b.txt
@@ -1 +1 @@
-old
+new
diff --git a/both.sh b/both.sh
--- a/both.sh
+++ b/both.sh
@@ -1 +1 @@
-a
+b
"
    );
    Ok(())
}
