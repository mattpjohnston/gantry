//! Host workspace snapshots. Supply trusted paths to private, quiescent directories.
//! The final root component and every component below it must be free of symlinks.
//! Use UTF-8 relative member names up to 4096 bytes. Control characters,
//! backslashes and colons are invalid in these names.
//! All operations omit `.git` and `.mcp.json` and their descendants at any depth.
//! Match ASCII case variants too, since the destination can be case-insensitive.

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, OpenOptions};
#[cfg(unix)]
use rustix::fs::OFlags;
#[cfg(target_os = "linux")]
use rustix::{
    fs::{Mode, ResolveFlags, openat2},
    io::Errno,
};
use similar::TextDiff;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io::{self, Cursor, Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tar::{Archive, Builder, EntryType, Header, PaxExtensions};

const MAX_PATH_BYTES: usize = 4096;
const MAX_EXTENSION_BYTES: u64 = 64 * 1024;

/// Each archive (including padding), total decoded regular-file bytes, each diff
/// input tree and the diff output must fit `max_bytes`. Each tree and archive has
/// its own entry limit.
#[derive(Clone, Copy, Debug)]
pub struct WorkspaceOptions<'a> {
    pub max_bytes: usize,
    pub max_entries: usize,
    /// Shared wall-clock budget across one `compute_host_diff` call; `similar`
    /// falls back to an approximate diff once exceeded.
    pub diff_timeout: Duration,
    /// Include owner-executable mode changes (`100644` vs `100755`) in diffs.
    /// Set to `false` when the guest filesystem does not preserve Unix modes.
    pub compare_modes: bool,
    /// Stop at the next entry or copy chunk.
    pub cancelled: Option<&'a AtomicBool>,
}

impl Default for WorkspaceOptions<'_> {
    fn default() -> Self {
        Self {
            max_bytes: 64 << 20,
            max_entries: 10_000,
            diff_timeout: Duration::from_secs(5),
            compare_modes: true,
            cancelled: None,
        }
    }
}

fn limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        "workspace exceeds the byte or entry limit",
    )
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid workspace path, file type or tar data",
    )
}

impl WorkspaceOptions<'_> {
    fn check(self) -> io::Result<()> {
        if self
            .cancelled
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            // Write::write_all retries Interrupted.
            return Err(io::Error::other("workspace operation cancelled"));
        }
        Ok(())
    }

    fn reserve(&mut self) -> io::Result<()> {
        self.check()?;
        self.max_entries = self.max_entries.checked_sub(1).ok_or_else(limit)?;
        Ok(())
    }
}

struct Output<'a> {
    bytes: Vec<u8>,
    options: WorkspaceOptions<'a>,
}

impl Write for Output<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.options.check()?;
        if buf.len() > self.options.max_bytes - self.bytes.len() {
            return Err(limit());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn excluded(path: &Path) -> bool {
    path.iter().any(|name| {
        let bytes = name.as_encoded_bytes();
        bytes.eq_ignore_ascii_case(b".git") || bytes.eq_ignore_ascii_case(b".mcp.json")
    })
}

fn open_root(path: &Path) -> io::Result<Dir> {
    // A trailing slash or "/." would make the kernel follow a final symlink.
    let path: PathBuf = path.components().collect();
    #[cfg(unix)]
    {
        let flags = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK;
        let fd = rustix::fs::open(path, flags, rustix::fs::Mode::empty())?;
        Ok(Dir::from_std_file(fd.into()))
    }
    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(&path)?.is_symlink() {
            return Err(invalid());
        }
        Dir::open_ambient_dir(path, cap_std::ambient_authority())
    }
}

fn file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.follow(FollowSymlinks::No);
    #[cfg(unix)]
    cap_std::fs::OpenOptionsExt::custom_flags(
        &mut options,
        (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed(),
    );
    options
}

#[cfg(target_os = "linux")]
const CONFINED_RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

fn open_sub_dir(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    #[cfg(target_os = "linux")]
    {
        let flags = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK;
        match openat2(parent, name, flags, Mode::empty(), CONFINED_RESOLVE) {
            Ok(fd) => return Ok(Dir::from_std_file(fd.into())),
            Err(Errno::NOSYS) => {}
            Err(err) => return Err(err.into()),
        }
    }
    parent.open_dir_nofollow(name)
}

fn open_file_read(parent: &Dir, name: &OsStr) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        match openat2(parent, name, flags, Mode::empty(), CONFINED_RESOLVE) {
            Ok(fd) => return Ok(File::from_std(fd.into())),
            Err(Errno::NOSYS) => {}
            Err(err) => return Err(err.into()),
        }
    }
    parent.open_with(name, file_options().read(true))
}

fn create_file_exclusive(parent: &Dir, name: &OsStr, mode: u32) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        let flags = OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK;
        match openat2(
            parent,
            name,
            flags,
            Mode::from_bits_truncate(mode),
            CONFINED_RESOLVE,
        ) {
            Ok(fd) => return Ok(File::from_std(fd.into())),
            Err(Errno::NOSYS) => {}
            Err(err) => return Err(err.into()),
        }
    }
    let mut options = file_options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    cap_std::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    parent.open_with(name, &options)
}

// FollowSymlinks::No applies to the last component only; `openat2` enforces
// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` on Linux.
fn directory(root: &Dir, path: &Path) -> io::Result<Dir> {
    path.iter()
        .try_fold(root.try_clone()?, |dir, name| open_sub_dir(&dir, name))
}

struct Tree<'a> {
    root: Dir,
    paths: BTreeMap<PathBuf, EntryType>,
    options: WorkspaceOptions<'a>,
}

impl<'a> Tree<'a> {
    fn scan(path: &Path, mut options: WorkspaceOptions<'a>) -> io::Result<Self> {
        options.check()?;
        let root = open_root(path)?;
        let mut paths = BTreeMap::new();
        let mut pending = vec![PathBuf::new()];
        while let Some(parent) = pending.pop() {
            for child in directory(&root, &parent)?.entries()? {
                options.check()?;
                let child = child?;
                let path = parent.join(child.file_name());
                if excluded(&path) {
                    continue;
                }
                options.reserve()?;
                validate_path(&path)?;
                let kind = child.file_type()?;
                let entry = if kind.is_dir() {
                    pending.push(path.clone());
                    EntryType::Directory
                } else if kind.is_file() {
                    EntryType::Regular
                } else {
                    return Err(invalid());
                };
                paths.insert(path, entry);
            }
        }
        Ok(Self {
            root,
            paths,
            options,
        })
    }

    fn open(&self, path: &Path) -> io::Result<(File, u64, u32)> {
        let parent = directory(&self.root, path.parent().ok_or_else(invalid)?)?;
        let file = open_file_read(&parent, path.file_name().ok_or_else(invalid)?)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(invalid());
        }
        #[cfg(unix)]
        let mode = cap_std::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
        #[cfg(not(unix))]
        let mode = 0o644;
        Ok((file, meta.len(), mode))
    }

    fn read(&mut self, path: &Path) -> io::Result<Option<(Vec<u8>, u32)>> {
        if self.paths.get(path) != Some(&EntryType::Regular) {
            return Ok(None);
        }
        let (file, len, mode) = self.open(path)?;
        let mut out = Output {
            bytes: Vec::new(),
            options: self.options,
        };
        if io::copy(&mut file.take(len), &mut out)? != len {
            return Err(invalid());
        }
        self.options.max_bytes -= out.bytes.len();
        Ok(Some((out.bytes, normalize_diff_mode(mode))))
    }
}

/// Pack files and directories in path order with fixed timestamps and ownership.
/// Reject symbolic links and special files. Pack each hard link as a separate file.
/// Preserve ordinary Unix file permission bits.
pub fn pack_workspace_tar(src: &Path, options: WorkspaceOptions<'_>) -> io::Result<Vec<u8>> {
    let tree = Tree::scan(src, options)?;
    let mut tar = Builder::new(Output {
        bytes: Vec::new(),
        options,
    });
    for (path, kind) in &tree.paths {
        let mut header = Header::new_gnu();
        header.set_entry_type(*kind);
        header.set_mtime(0);
        if kind.is_dir() {
            header.set_mode(0o755);
            header.set_size(0);
            tar.append_data(&mut header, path, io::empty())?;
        } else {
            let (file, len, mode) = tree.open(path)?;
            header.set_mode(mode);
            header.set_size(len);
            let mut data = file.take(len);
            tar.append_data(&mut header, path, &mut data)?;
            if data.limit() != 0 {
                return Err(invalid());
            }
        }
    }
    Ok(tar.into_inner()?.bytes)
}

fn validate_path(path: &Path) -> io::Result<()> {
    let name = path.to_str().ok_or_else(invalid)?;
    if name.is_empty()
        || name.len() > MAX_PATH_BYTES
        || name.contains(['\\', ':'])
        || name.chars().any(char::is_control)
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(invalid());
    }
    Ok(())
}

// Scan raw headers before tar buffers extensions. A PAX size override would
// move the next header in the decoded pass and invalidate this scan.
fn check_archive(bytes: &[u8], options: &mut WorkspaceOptions<'_>) -> io::Result<()> {
    options.check()?;
    if bytes.len() > options.max_bytes {
        return Err(limit());
    }
    let mut end = 0;
    let mut directories = 0;
    let mut decoded_bytes: usize = 0;
    for entry in Archive::new(Cursor::new(bytes))
        .entries_with_seek()?
        .raw(true)
    {
        options.check()?;
        let entry = entry?;
        let offset = usize::try_from(entry.raw_file_position()).map_err(|_| invalid())?;
        let size = usize::try_from(entry.size()).map_err(|_| invalid())?;
        end = offset
            .checked_add(size)
            .and_then(|n| n.checked_next_multiple_of(512))
            .ok_or_else(invalid)?;
        if end > bytes.len() {
            return Err(invalid());
        }
        match entry.header().entry_type() {
            EntryType::Regular => {
                options.reserve()?;
                decoded_bytes = decoded_bytes.checked_add(size).ok_or_else(limit)?;
                if decoded_bytes > options.max_bytes {
                    return Err(limit());
                }
            }
            EntryType::Directory if size == 0 => {
                options.reserve()?;
                directories += 1;
            }
            EntryType::GNULongName if entry.size() <= MAX_EXTENSION_BYTES => {}
            EntryType::XHeader if entry.size() <= MAX_EXTENSION_BYTES => {
                for record in PaxExtensions::new(&bytes[offset..offset + size]) {
                    let key = record?.key_bytes();
                    if key == b"size" || key.starts_with(b"GNU.sparse.") {
                        return Err(invalid());
                    }
                }
            }
            _ => return Err(invalid()),
        }
    }
    let tail = &bytes[end..];
    if tail.len() < 1024 || !tail.len().is_multiple_of(512) {
        return Err(invalid());
    }
    for block in tail.chunks(8192) {
        options.check()?;
        if block.iter().any(|b| *b != 0) {
            return Err(invalid());
        }
    }
    // Count directories on creation, even when children precede their parents.
    options.max_entries += directories;
    Ok(())
}

struct Extraction<'a> {
    root: Dir,
    created: Vec<(PathBuf, EntryType)>,
    options: WorkspaceOptions<'a>,
    remaining_bytes: u64,
}

impl Extraction<'_> {
    fn ensure_dirs(&mut self, path: &Path) -> io::Result<Dir> {
        let mut parent = self.root.try_clone()?;
        let mut relative = PathBuf::new();
        for name in path {
            self.options.check()?;
            relative.push(name);
            parent = match open_sub_dir(&parent, name) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.options.reserve()?;
                    parent.create_dir(name)?;
                    self.created.push((relative.clone(), EntryType::Directory));
                    open_sub_dir(&parent, name)?
                }
                result => result?,
            };
        }
        Ok(parent)
    }

    fn extract(&mut self, bytes: &[u8]) -> io::Result<()> {
        for entry in Archive::new(Cursor::new(bytes)).entries_with_seek()? {
            self.options.check()?;
            let mut entry = entry?;
            let kind = entry.header().entry_type();
            let mode = entry.header().mode()?;
            let raw = entry.path()?;
            validate_path(&raw)?;
            if mode & 0o6000 != 0 || !(kind.is_file() || kind.is_dir()) {
                return Err(invalid());
            }
            if excluded(&raw) {
                continue;
            }
            let path: PathBuf = raw
                .components()
                .filter(|c| *c != Component::CurDir)
                .collect();
            if kind.is_dir() {
                self.ensure_dirs(&path)?;
                continue;
            }
            let name = entry.path_bytes();
            if name.ends_with(b"/") || name.ends_with(b"/.") {
                return Err(invalid());
            }
            let mut left = entry.size();
            if left > self.remaining_bytes {
                return Err(limit());
            }
            let parent = self.ensure_dirs(path.parent().ok_or_else(invalid)?)?;
            // Strip special bits (`0o7000`) and keep owner r/w so read-only guest
            // files can still be diffed and cleaned up on the host.
            let file_mode = (mode & 0o777) | 0o600;
            let mut file =
                create_file_exclusive(&parent, path.file_name().ok_or_else(invalid)?, file_mode)?;
            self.created.push((path, kind));
            if !file.metadata()?.is_file() {
                return Err(invalid());
            }
            while left != 0 {
                self.options.check()?;
                let chunk = (1 << 20).min(left).min(self.remaining_bytes);
                let n = io::copy(&mut (&mut entry).take(chunk), &mut file)?;
                if n == 0 {
                    return Err(invalid());
                }
                self.remaining_bytes = self.remaining_bytes.checked_sub(n).ok_or_else(limit)?;
                left -= n;
            }
        }
        self.options.check()
    }
}

impl Drop for Extraction<'_> {
    fn drop(&mut self) {
        for (path, kind) in self.created.iter().rev() {
            let _ = if kind.is_dir() {
                self.root.remove_dir(path)
            } else {
                self.root.remove_file(path)
            };
        }
    }
}

/// Extract an untrusted tar into an existing private directory. The caller
/// must exclude concurrent writers until this returns. Reject special entries,
/// unsafe paths, privileged modes and overwrites. Roll back new entries on error.
/// Both declared members and files plus newly created ancestors must fit the
/// entry limit. Even discarded members count toward the archive limits.
pub fn extract_workspace_confined(
    bytes: &[u8],
    dest: &Path,
    mut options: WorkspaceOptions<'_>,
) -> io::Result<()> {
    check_archive(bytes, &mut options)?;
    let remaining_bytes = u64::try_from(options.max_bytes).unwrap_or(u64::MAX);
    let mut extraction = Extraction {
        root: open_root(dest)?,
        created: Vec::new(),
        options,
        remaining_bytes,
    };
    extraction.extract(bytes)?;
    extraction.created.clear();
    Ok(())
}

fn normalize_diff_mode(mode: u32) -> u32 {
    if mode & 0o100 != 0 {
        0o100_755
    } else {
        0o100_644
    }
}

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok().filter(|s| {
        // A bare carriage return can overwrite earlier text in a terminal.
        s.split('\r').skip(1).all(|part| part.starts_with('\n'))
            && !s
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    })
}

/// Compare file contents and, when `options.compare_modes` is `true`, owner-executable
/// mode bits (`100644` vs `100755`) in path order. Emits Git-format diffs with `diff --git`
/// and mode headers for every changed entry. Added and removed files use `/dev/null` on
/// unified headers. Report binary changes by name only. Ignore non-executable permission
/// bits and empty directories.
pub fn compute_host_diff(
    baseline: &Path,
    exported: &Path,
    options: WorkspaceOptions<'_>,
) -> io::Result<String> {
    let diff_deadline = Instant::now().checked_add(options.diff_timeout);
    let mut before = Tree::scan(baseline, options)?;
    let mut after = Tree::scan(exported, options)?;
    let paths: BTreeSet<_> = before
        .paths
        .keys()
        .chain(after.paths.keys())
        .cloned()
        .collect();
    let mut out = Output {
        bytes: Vec::new(),
        options,
    };
    for path in paths {
        options.check()?;
        let old = before.read(&path)?;
        let new = after.read(&path)?;
        let old_bytes = old.as_ref().map(|(bytes, _)| bytes.as_slice());
        let new_bytes = new.as_ref().map(|(bytes, _)| bytes.as_slice());
        let mode_changed = if options.compare_modes {
            match (&old, &new) {
                (Some((_, old_mode)), Some((_, new_mode))) if old_mode != new_mode => {
                    Some((*old_mode, *new_mode))
                }
                _ => None,
            }
        } else {
            None
        };
        if old_bytes == new_bytes && mode_changed.is_none() {
            continue;
        }
        let display = path.display();
        writeln!(out, "diff --git a/{display} b/{display}")?;
        match (&old, &new) {
            (None, Some((_, new_mode))) => {
                let mode = if options.compare_modes {
                    *new_mode
                } else {
                    0o100_644
                };
                writeln!(out, "new file mode {mode:06o}")?;
            }
            (Some((_, old_mode)), None) => {
                let mode = if options.compare_modes {
                    *old_mode
                } else {
                    0o100_644
                };
                writeln!(out, "deleted file mode {mode:06o}")?;
            }
            _ => {
                if let Some((old_mode, new_mode)) = mode_changed {
                    writeln!(out, "old mode {old_mode:06o}\nnew mode {new_mode:06o}")?;
                }
            }
        }
        if old_bytes != new_bytes {
            let a = if old.is_some() {
                format!("a/{display}")
            } else {
                "/dev/null".to_owned()
            };
            let b = if new.is_some() {
                format!("b/{display}")
            } else {
                "/dev/null".to_owned()
            };
            writeln!(out, "--- {a}\n+++ {b}")?;
            match (
                old_bytes.map_or(Some(""), text),
                new_bytes.map_or(Some(""), text),
            ) {
                (Some(left), Some(right)) => {
                    let mut diff = TextDiff::configure();
                    if let Some(deadline) = diff_deadline {
                        diff.deadline(deadline);
                    }
                    diff.diff_lines(left, right)
                        .unified_diff()
                        .to_writer(&mut out)?;
                }
                _ => writeln!(out, "Binary files {a} and {b} differ")?,
            }
        }
    }
    options.check()?;
    String::from_utf8(out.bytes).map_err(|_| invalid())
}
