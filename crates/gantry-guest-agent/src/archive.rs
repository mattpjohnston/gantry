use crate::server::{Input, Stream};
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use gantry_guest_protocol::{FrameKind, ProtocolError as Error};
#[cfg(unix)]
use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    sync::{Mutex, PoisonError},
    time::UNIX_EPOCH,
};
use tar::{Archive, Builder, EntryType, Header, PaxExtensions};
use tokio::{io::AsyncWriteExt, sync::oneshot, task::spawn_blocking};

type Result<T> = std::result::Result<T, Error>;

/// The tar crate buffers a whole name or PAX record, whatever size it claims.
const MAX_EXTENSION_BYTES: u64 = 64 * 1024;
/// Linux cannot open a longer path. This also bounds the member list in memory.
const MAX_PATH_BYTES: usize = 4096;

/// Extraction runs one copy at a time, so a retry cannot meet files that an
/// abandoned copy is still removing.
static EXTRACT: Mutex<()> = Mutex::new(());

struct Budget {
    left: u64,
    entries: usize,
    stop: oneshot::Sender<()>,
}

impl Budget {
    fn new(limit: u64, stop: oneshot::Sender<()>) -> Self {
        Self {
            left: limit.min(1 << 30),
            entries: 10_000,
            stop,
        }
    }

    fn check(&self) -> Result<()> {
        if self.stop.is_closed() {
            return Err(Error::Disconnected);
        }
        Ok(())
    }

    fn charge(&mut self, bytes: u64) -> Result<()> {
        self.check()?;
        self.entries = self.entries.checked_sub(1).ok_or(Error::Oversized)?;
        self.left = self.left.checked_sub(bytes).ok_or(Error::Oversized)?;
        Ok(())
    }
}

/// A trailing slash or "/." makes the kernel follow the final symlink.
fn normalize(path: &str) -> PathBuf {
    Path::new(path).components().collect()
}

pub(crate) async fn copy_in(
    stream: &Stream,
    dest: &str,
    limit: u64,
    mut input: Input,
    mut stop: oneshot::Receiver<()>,
) -> Result<u64> {
    let dest = normalize(dest);
    // Dropping the guard tells the filesystem worker to give up.
    let (worker_stop, guard) = oneshot::channel();
    let budget = Budget::new(limit, worker_stop);
    // Spool privately so a slow peer cannot pin a filesystem worker or
    // require an archive-sized allocation.
    let spool = async {
        let mut file = tokio::fs::File::from_std(tempfile::tempfile()?);
        let mut size = 0;
        while let Some(data) = input.recv().await {
            size += data.len() as u64;
            if size > budget.left {
                return Err(Error::Oversized);
            }
            file.write_all(&data).await?;
            stream.consumed(data.len()).await?;
        }
        file.flush().await?;
        Ok((file.into_std().await, size))
    };
    let (file, size) = tokio::select! {
        biased;
        _ = &mut stop => return Err(Error::Disconnected),
        spooled = spool => spooled?,
    };
    // A rejected copy also ends its input. Do not mistake that for completion.
    if !matches!(stop.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
        return Err(Error::Disconnected);
    }
    let mut work = spawn_blocking(move || unpack(file, &dest, budget, size));
    let done = tokio::select! {
        done = &mut work => done,
        // Report a cancelled copy only after its files are gone.
        _ = &mut stop => {
            drop(guard);
            work.await
        }
    };
    done.map_err(io::Error::other)??;
    Ok(size)
}

pub(crate) async fn copy_out(stream: &Stream, src: &str, limit: u64) -> Result<u64> {
    let src = normalize(src);
    let (worker_stop, _guard) = oneshot::channel();
    let budget = Budget::new(limit, worker_stop);
    let (file, size) = spawn_blocking(move || pack(tempfile::tempfile()?, &src, budget))
        .await
        .map_err(io::Error::other)??;
    stream
        .drain(&mut tokio::fs::File::from_std(file), FrameKind::CopyData)
        .await?;
    Ok(size)
}

#[cfg(unix)]
fn open_root(path: &Path) -> io::Result<Dir> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = open(path, flags, Mode::empty())?;
    Ok(Dir::from_std_file(File::from(fd)))
}

#[cfg(not(unix))]
fn open_root(path: &Path) -> io::Result<Dir> {
    if std::fs::symlink_metadata(path)?.is_symlink() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Dir::open_ambient_dir(path, cap_std::ambient_authority())
}

/// Open a file that was regular when last looked at. A running program can swap
/// it for a FIFO, which must not block the open, or for a symlink.
fn open_file(root: &Dir, path: &Path) -> io::Result<cap_std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    cap_std::fs::OpenOptionsExt::custom_flags(
        &mut options,
        (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed(),
    );
    root.open_with(path, &options)
}

/// Everything a copy created, removed in reverse unless the copy commits.
/// Entries that already existed are never recorded here.
#[derive(Default)]
struct Undo {
    outside: Vec<PathBuf>,
    root: Option<Dir>,
    inside: Vec<PathBuf>,
}

impl Undo {
    fn commit(mut self) {
        self.outside.clear();
        self.inside.clear();
    }
}

impl Drop for Undo {
    fn drop(&mut self) {
        // An open directory cannot be removed on every platform.
        if let Some(root) = self.root.take() {
            for path in self.inside.iter().rev() {
                let _ = root.remove_file(path).or_else(|_| root.remove_dir(path));
            }
        }
        for path in self.outside.iter().rev() {
            let _ = std::fs::remove_dir(path);
        }
    }
}

/// One archive member can imply thousands of parents, so each new directory
/// counts as an entry. That also bounds the paths kept for rollback.
fn create_dirs(
    path: &Path,
    budget: &mut Budget,
    lookup: impl Fn(&Path) -> io::Result<()>,
    create: impl Fn(&Path) -> io::Result<()>,
    created: &mut Vec<PathBuf>,
) -> Result<()> {
    let absent = |p: &Path| lookup(p).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
    let missing: Vec<_> = path
        .ancestors()
        .take_while(|p| !p.as_os_str().is_empty() && absent(p))
        .collect();
    for dir in missing.into_iter().rev() {
        budget.charge(0)?;
        match create(dir) {
            Ok(()) => created.push(dir.to_path_buf()),
            // Someone else made it first, so it is not ours to remove.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Reject members from their raw headers, before the tar crate interprets any
/// of them. Only files, directories and their long names are supported.
fn check_headers(file: &mut File, budget: &Budget) -> Result<()> {
    file.rewind()?;
    for entry in Archive::new(file).entries_with_seek()?.raw(true) {
        budget.check()?;
        let mut entry = entry?;
        match entry.header().entry_type() {
            EntryType::Regular | EntryType::Directory => {}
            _ if entry.size() > MAX_EXTENSION_BYTES => return Err(Error::Oversized),
            EntryType::GNULongName => {}
            EntryType::XHeader => {
                let mut records = Vec::new();
                entry.read_to_end(&mut records)?;
                // A size record moves the next header, which would hide it from
                // this scan. Real archives need one only beyond 8 GiB.
                if PaxExtensions::new(&records)
                    .any(|record| !record.is_ok_and(|r| r.key_bytes() != b"size"))
                {
                    return Err(Error::Invalid);
                }
            }
            _ => return Err(Error::Invalid),
        }
    }
    Ok(())
}

struct Member {
    path: PathBuf,
    dir: bool,
    offset: u64,
    len: u64,
    #[cfg(unix)]
    mode: u32,
}

/// Validate every member before creating anything at the destination.
fn members(file: &mut File, budget: &mut Budget, size: u64) -> Result<Vec<Member>> {
    check_headers(file, budget)?;
    file.rewind()?;
    let mut members = Vec::new();
    let mut end = 0;
    for entry in Archive::new(&mut *file).entries_with_seek()? {
        let entry = entry?;
        let raw = entry.path()?;
        let mode = entry.header().mode()?;
        let kind = entry.header().entry_type();
        budget.charge(entry.size())?;
        if !(kind.is_file() || kind.is_dir() && entry.size() == 0)
            || mode & 0o6000 != 0
            || raw.as_os_str().is_empty()
            || raw.as_os_str().len() > MAX_PATH_BYTES
            || kind.is_file() && entry.path_bytes().ends_with(b"/")
            || raw
                .components()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(Error::Invalid);
        }
        let offset = entry.raw_file_position();
        end = offset + entry.size().next_multiple_of(512);
        members.push(Member {
            path: raw
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .collect(),
            dir: kind.is_dir(),
            offset,
            len: entry.size(),
            #[cfg(unix)]
            mode,
        });
    }
    if size < end + 1024 || !size.is_multiple_of(512) {
        return Err(Error::Invalid);
    }
    file.seek(SeekFrom::Start(end))?;
    let mut tail = [0; 8192];
    while let n @ 1.. = file.read(&mut tail)? {
        if tail[..n].iter().any(|b| *b != 0) {
            return Err(Error::Invalid);
        }
    }
    Ok(members)
}

fn unpack(mut file: File, dest: &Path, mut budget: Budget, size: u64) -> Result<()> {
    let members = members(&mut file, &mut budget, size)?;
    // Declared before `undo` so that rollback finishes under the lock.
    let _turn = EXTRACT.lock().unwrap_or_else(PoisonError::into_inner);
    let mut undo = Undo::default();
    // `members` reserved every entry to cap validation size; refund directory
    // entries up front so order cannot double-charge created directories.
    let explicit_dirs = members.iter().filter(|m| m.dir).count();
    budget.entries = budget.entries.saturating_add(explicit_dirs);
    create_dirs(
        dest,
        &mut budget,
        |p| std::fs::symlink_metadata(p).map(drop),
        |p| std::fs::create_dir(p),
        &mut undo.outside,
    )?;
    let root = &*undo.root.insert(open_root(dest)?);
    for member in members {
        budget.check()?;
        let path = member.path;
        let dirs = if member.dir {
            Some(path.as_path())
        } else {
            path.parent()
        };
        if let Some(dirs) = dirs.filter(|p| !p.as_os_str().is_empty()) {
            create_dirs(
                dirs,
                &mut budget,
                |p| root.symlink_metadata(p).map(drop),
                |p| root.create_dir(p),
                &mut undo.inside,
            )?;
            if !root.metadata(dirs)?.is_dir() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
            }
        }
        if member.dir {
            continue;
        }
        // Never truncate a pre-existing hard link, symlink or special file.
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        cap_std::fs::OpenOptionsExt::mode(&mut options, member.mode & 0o777);
        let mut target = root.open_with(&path, &options)?;
        undo.inside.push(path);
        file.seek(SeekFrom::Start(member.offset))?;
        let mut data = (&file).take(member.len);
        while data.limit() != 0 {
            budget.check()?;
            if io::copy(&mut (&mut data).take(1 << 20), &mut target)? == 0 {
                return Err(Error::Invalid);
            }
        }
    }
    budget.check()?;
    undo.commit();
    Ok(())
}

fn pack(mut file: File, src: &Path, mut budget: Budget) -> Result<(File, u64)> {
    let limit = budget.left;
    let src = std::path::absolute(src)?;
    let meta = std::fs::symlink_metadata(&src)?;
    let (dir, first) = if meta.is_dir() {
        (src.as_path(), PathBuf::from("."))
    } else if meta.is_file() {
        (
            src.parent().ok_or(Error::Invalid)?,
            PathBuf::from(src.file_name().ok_or(Error::Invalid)?),
        )
    } else {
        return Err(Error::Invalid);
    };
    let root = open_root(dir)?;
    let single_file = meta.is_file();
    let mut todo = vec![first];
    let mut tar = Builder::new(&mut file);
    while let Some(path) = todo.pop() {
        let meta = root.symlink_metadata(&path)?;
        if single_file && !meta.is_file() {
            return Err(Error::Invalid);
        }
        let mut header = Header::new_gnu();
        #[cfg(unix)]
        header.set_mode(cap_std::fs::PermissionsExt::mode(&meta.permissions()) & 0o777);
        #[cfg(not(unix))]
        header.set_mode(if meta.is_dir() { 0o755 } else { 0o644 });
        // Times before 1970 keep the header's default of zero.
        if let Ok(modified) = meta.modified()
            && let Ok(time) = modified.into_std().duration_since(UNIX_EPOCH)
        {
            header.set_mtime(time.as_secs());
        }
        if meta.is_dir() {
            if path != Path::new(".") {
                budget.charge(512)?;
                header.set_entry_type(EntryType::Directory);
                header.set_size(0);
                tar.append_data(&mut header, &path, io::empty())?;
            }
            for child in root.read_dir(&path)? {
                if todo.len() >= budget.entries {
                    return Err(Error::Oversized);
                }
                todo.push(path.join(child?.file_name()));
            }
        } else if meta.is_file() {
            let source = open_file(&root, &path)?;
            let meta = source.metadata()?;
            if !meta.is_file() {
                return Err(Error::Invalid);
            }
            budget.charge(meta.len().saturating_add(512))?;
            header.set_entry_type(EntryType::Regular);
            header.set_size(meta.len());
            let mut data = source.take(meta.len());
            tar.append_data(&mut header, path, &mut data)?;
            if data.limit() != 0 {
                return Err(Error::Invalid);
            }
        }
        // Symlinks, sockets, FIFOs and devices are left out, as documented.
    }
    tar.into_inner()?;
    let size = file.stream_position()?;
    if size > limit {
        return Err(Error::Oversized);
    }
    file.rewind()?;
    Ok((file, size))
}
