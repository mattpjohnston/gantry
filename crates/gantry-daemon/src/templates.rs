//! Named VM templates written by `scripts/images/prepare-*-template.sh`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, OpenOptions};
use gantry_vm::{BootSpec, GuestOs, VmError};
use ring::digest::{Context, SHA256};
#[cfg(unix)]
use rustix::fs::Mode;
#[cfg(unix)]
use rustix::fs::OFlags;
#[cfg(target_os = "linux")]
use rustix::fs::ResolveFlags;
#[cfg(target_os = "linux")]
use rustix::fs::openat2;
#[cfg(unix)]
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

const SCHEMA_V1: &str = "gantry.template/v1";
const HASH_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const MANIFEST_RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);
#[cfg(target_os = "linux")]
const ENTRY_RESOLVE: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_MAGICLINKS);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pub os: GuestOs,
    pub boot: BootSpec,
    /// The manifest's own SHA-256 entries, sorted by path. Use [`verify_template`] to rehash files.
    pub image_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TemplateFileVerification {
    pub path: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub bytes: u64,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TemplateVerification {
    pub name: String,
    pub dir: PathBuf,
    pub os: GuestOs,
    pub image_digest: String,
    pub files: Vec<TemplateFileVerification>,
    pub total_bytes: u64,
    pub ok: bool,
}

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    os: GuestOs,
    boot: ManifestBoot,
    sha256: BTreeMap<String, String>,
}

struct ValidatedManifest {
    root_dir: Dir,
    root: PathBuf,
    manifest: Manifest,
    image_digest: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum ManifestBoot {
    LinuxDirect {
        kernel_path: PathBuf,
        initramfs_path: Option<PathBuf>,
        base_rootfs_path: PathBuf,
        #[serde(default)]
        extra_cmdline: String,
    },
    QemuUefi {
        base_disk_path: PathBuf,
        base_nvram_path: PathBuf,
        base_tpm_dir: Option<PathBuf>,
        secure_boot: bool,
    },
}

/// Returns `true` for 1 to 64 ASCII letters, digits, `-`, `_` or single `.`, not starting with `.`.
pub(crate) fn is_safe_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn invalid(name: &str, problem: impl std::fmt::Display) -> VmError {
    VmError::InvalidSpec(format!("template `{name}`: {problem}"))
}

fn template_io_error(name: &str, subject: &str, op: &'static str, source: io::Error) -> VmError {
    VmError::io(format!("{op} ({name}: {subject})"), source)
}

fn classify_io_error(name: &str, subject: &str, op: &'static str, err: io::Error) -> VmError {
    // cap-std reports confinement escapes as synthetic PermissionDenied (no OS errno),
    // whereas real OS EACCES/EPERM always carries a raw_os_error.
    let cap_escape = err.kind() == io::ErrorKind::PermissionDenied && err.raw_os_error().is_none();
    let structural = cap_escape
        || matches!(
            err.kind(),
            io::ErrorKind::NotFound
                | io::ErrorKind::NotADirectory
                | io::ErrorKind::IsADirectory
                | io::ErrorKind::InvalidInput
        );
    #[cfg(unix)]
    let structural = structural
        || matches!(
            err.raw_os_error(),
            Some(code)
                if code == Errno::LOOP.raw_os_error()
                    || code == Errno::XDEV.raw_os_error()
                    || code == Errno::NAMETOOLONG.raw_os_error()
                    // Opening a Unix domain socket fails with ENXIO before stat runs.
                    || code == Errno::NXIO.raw_os_error()
        );
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    let structural = structural || err.raw_os_error() == Some(Errno::OPNOTSUPP.raw_os_error());
    if structural {
        invalid(name, format!("{subject}: {err}"))
    } else {
        template_io_error(name, subject, op, err)
    }
}

/// The `sha256` key of a path in the template, or `None` if it could lead out of it or contains NUL.
fn digest_key(relative: &Path) -> Option<String> {
    let parts: Option<Vec<&str>> = relative
        .components()
        .map(|part| match part {
            Component::Normal(name) => name.to_str().filter(|s| !s.contains('\0')),
            _ => None,
        })
        .collect();
    parts
        .filter(|parts| !parts.is_empty())
        .map(|parts| parts.join("/"))
}

fn open_template_root(dir: &Path, name: &str) -> Result<(Dir, PathBuf), VmError> {
    // A trailing slash or "/." would make the kernel follow a final symlink.
    let clean: PathBuf = dir.components().collect();
    let subject = format!("directory {}", clean.display());
    let root_dir = {
        #[cfg(unix)]
        {
            let flags = OFlags::RDONLY
                | OFlags::DIRECTORY
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK;
            let fd = rustix::fs::open(&clean, flags, Mode::empty()).map_err(|err| {
                classify_io_error(name, &subject, "open template directory", err.into())
            })?;
            Dir::from_std_file(fd.into())
        }
        #[cfg(not(unix))]
        {
            let meta = fs::symlink_metadata(&clean)
                .map_err(|err| classify_io_error(name, &subject, "stat template directory", err))?;
            if !meta.is_dir() {
                return Err(invalid(name, "it is not a directory"));
            }
            Dir::open_ambient_dir(&clean, cap_std::ambient_authority())
                .map_err(|err| classify_io_error(name, &subject, "open template directory", err))?
        }
    };
    let root = fs::canonicalize(&clean)
        .map_err(|err| classify_io_error(name, &subject, "canonicalize template directory", err))?;
    Ok((root_dir, root))
}

fn nonblock_read_options(follow: FollowSymlinks) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).follow(follow);
    #[cfg(unix)]
    cap_std::fs::OpenOptionsExt::custom_flags(
        &mut options,
        match follow {
            FollowSymlinks::No => (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed(),
            FollowSymlinks::Yes => OFlags::NONBLOCK.bits().cast_signed(),
        },
    );
    options
}

fn open_manifest_file(root_dir: &Dir, name: &str) -> Result<File, VmError> {
    let file = {
        #[cfg(target_os = "linux")]
        {
            let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
            match openat2(
                root_dir,
                "manifest.json",
                flags,
                Mode::empty(),
                MANIFEST_RESOLVE,
            ) {
                Ok(fd) => File::from_std(fd.into()),
                Err(Errno::NOSYS) => root_dir
                    .open_with("manifest.json", &nonblock_read_options(FollowSymlinks::No))
                    .map_err(|err| {
                        classify_io_error(name, "manifest.json", "open template manifest", err)
                    })?,
                Err(err) => {
                    return Err(classify_io_error(
                        name,
                        "manifest.json",
                        "open template manifest",
                        err.into(),
                    ));
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            root_dir
                .open_with("manifest.json", &nonblock_read_options(FollowSymlinks::No))
                .map_err(|err| {
                    classify_io_error(name, "manifest.json", "open template manifest", err)
                })?
        }
    };
    let meta = file.metadata().map_err(|source| {
        template_io_error(name, "manifest.json", "stat template manifest", source)
    })?;
    if !meta.is_file() {
        return Err(invalid(name, "manifest.json: it is not a regular file"));
    }
    Ok(file)
}

fn open_confined_regular_file(root_dir: &Dir, name: &str, key: &str) -> Result<File, VmError> {
    // Allow internal symlinks (`inner -> vmlinuz`, `installer-link.ps1 -> ...`) while confining
    // resolution strictly beneath `root_dir` and never blocking on FIFOs.
    let file = {
        #[cfg(target_os = "linux")]
        {
            let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
            match openat2(root_dir, key, flags, Mode::empty(), ENTRY_RESOLVE) {
                Ok(fd) => File::from_std(fd.into()),
                Err(Errno::NOSYS) => root_dir
                    .open_with(key, &nonblock_read_options(FollowSymlinks::Yes))
                    .map_err(|err| classify_io_error(name, key, "open template file", err))?,
                Err(err) => {
                    return Err(classify_io_error(
                        name,
                        key,
                        "open template file",
                        err.into(),
                    ));
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            root_dir
                .open_with(key, &nonblock_read_options(FollowSymlinks::Yes))
                .map_err(|err| classify_io_error(name, key, "open template file", err))?
        }
    };
    let meta = file
        .metadata()
        .map_err(|source| template_io_error(name, key, "stat template file", source))?;
    if !meta.is_file() {
        return Err(invalid(name, format!("{key} is not a regular file")));
    }
    Ok(file)
}

fn open_confined_dir(root_dir: &Dir, name: &str, key: &str) -> Result<Dir, VmError> {
    #[cfg(target_os = "linux")]
    {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK;
        match openat2(root_dir, key, flags, Mode::empty(), ENTRY_RESOLVE) {
            Ok(fd) => return Ok(Dir::from_std_file(fd.into())),
            Err(Errno::NOSYS) => {}
            Err(err) => {
                return Err(classify_io_error(
                    name,
                    key,
                    "open template subdirectory",
                    err.into(),
                ));
            }
        }
    }
    root_dir
        .open_dir(key)
        .map_err(|err| classify_io_error(name, key, "open template subdirectory", err))
}

/// Lists the files below `dir`, whose own key is `key`. Fails if there is anything else.
fn files_below(dir: &Dir, name: &str, key: &str, files: &mut Vec<String>) -> Result<(), VmError> {
    let entries = dir
        .entries()
        .map_err(|err| classify_io_error(name, key, "read template subdirectory", err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| classify_io_error(name, key, "read template subdirectory entry", err))?;
        let file_name = entry.file_name();
        let Some(file_name_utf8) = file_name.to_str() else {
            return Err(invalid(
                name,
                format!("{key} contains a non-UTF-8 filename"),
            ));
        };
        let child_key = format!("{key}/{file_name_utf8}");
        let kind = entry
            .file_type()
            .map_err(|err| classify_io_error(name, &child_key, "stat template entry", err))?;
        if kind.is_dir() {
            let sub = dir.open_dir_nofollow(file_name).map_err(|err| {
                classify_io_error(name, &child_key, "open template subdirectory", err)
            })?;
            files_below(&sub, name, &child_key, files)?;
        } else if kind.is_file() {
            files.push(child_key);
        } else {
            return Err(invalid(name, format!("{child_key} is not a regular file")));
        }
    }
    Ok(())
}

/// Resolves a path of the manifest: a file with a digest, or if `is_dir` a directory in which every
/// file has one.
fn resolve(
    root_dir: &Dir,
    root: &Path,
    name: &str,
    digests: &BTreeMap<String, String>,
    relative: &Path,
    is_dir: bool,
) -> Result<PathBuf, VmError> {
    let shown = relative.display();
    let key = digest_key(relative)
        .ok_or_else(|| invalid(name, format!("{shown} is outside the template")))?;
    let mut files = Vec::new();
    if is_dir {
        let sub = open_confined_dir(root_dir, name, &key)?;
        files_below(&sub, name, &key, &mut files)?;
    } else {
        let _file = open_confined_regular_file(root_dir, name, &key)?;
        files.push(key.clone());
    }
    if files.is_empty() {
        return Err(invalid(name, format!("{shown} has no files")));
    }
    if let Some(file) = files.iter().find(|file| !digests.contains_key(*file)) {
        return Err(invalid(name, format!("{file} has no SHA-256 digest")));
    }
    let path = fs::canonicalize(root.join(&key))
        .map_err(|err| classify_io_error(name, &key, "canonicalize template path", err))?;
    if path == root || !path.starts_with(root) {
        return Err(invalid(name, format!("{shown} is outside the template")));
    }
    Ok(path)
}

fn load_validated_manifest(templates_dir: &Path, name: &str) -> Result<ValidatedManifest, VmError> {
    if !is_safe_name(name) {
        return Err(VmError::InvalidSpec(format!(
            "invalid template name {name:?}"
        )));
    }
    let (root_dir, root) = open_template_root(&templates_dir.join(name), name)?;
    let mut manifest_file = open_manifest_file(&root_dir, name)?;
    let mut raw = Vec::new();
    manifest_file.read_to_end(&mut raw).map_err(|source| {
        template_io_error(name, "manifest.json", "read template manifest", source)
    })?;
    let manifest: Manifest = serde_json::from_slice(&raw)
        .map_err(|err| invalid(name, format!("manifest.json: {err}")))?;
    if manifest.schema != SCHEMA_V1 {
        return Err(invalid(name, format!("schema must be `{SCHEMA_V1}`")));
    }
    for (key, hex) in &manifest.sha256 {
        if digest_key(Path::new(key)).as_deref() != Some(key.as_str()) {
            return Err(invalid(
                name,
                format!("invalid SHA-256 path key `{key}` in manifest"),
            ));
        }
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid(name, format!("bad SHA-256 digest for `{key}`")));
        }
    }
    let entries: Vec<_> = manifest
        .sha256
        .iter()
        .map(|(path, hex)| format!("{path}=sha256:{}", hex.to_ascii_lowercase()))
        .collect();
    Ok(ValidatedManifest {
        root_dir,
        root,
        manifest,
        image_digest: entries.join(","),
    })
}

fn resolve_boot(
    name: &str,
    root_dir: &Dir,
    root: &Path,
    digests: &BTreeMap<String, String>,
    manifest_os: GuestOs,
    manifest_boot: ManifestBoot,
    ovmf_code_path: &Path,
) -> Result<BootSpec, VmError> {
    let file = |relative: PathBuf| resolve(root_dir, root, name, digests, &relative, false);
    let dir = |relative: PathBuf| resolve(root_dir, root, name, digests, &relative, true);
    Ok(match manifest_boot {
        ManifestBoot::LinuxDirect {
            kernel_path,
            initramfs_path,
            base_rootfs_path,
            extra_cmdline,
        } => BootSpec::LinuxDirect {
            kernel_path: file(kernel_path)?,
            initramfs_path: initramfs_path.map(file).transpose()?,
            base_rootfs_path: file(base_rootfs_path)?,
            extra_cmdline,
        },
        ManifestBoot::QemuUefi {
            base_disk_path,
            base_nvram_path,
            base_tpm_dir,
            secure_boot,
        } => BootSpec::QemuUefi {
            base_disk_path: file(base_disk_path)?,
            ovmf_code_path: ovmf_code_path.to_owned(),
            base_nvram_path: file(base_nvram_path)?,
            base_tpm_dir: base_tpm_dir.map(dir).transpose()?,
            secure_boot,
            hyperv_enlightenments: manifest_os == GuestOs::Windows,
        },
    })
}

/// Loads `<templates_dir>/<name>/manifest.json`. Fails if a boot file has no digest or lies outside
/// the template directory, directly or through a symlink. The template directory and its manifest must
/// not be symlinks themselves.
pub fn load_template(
    templates_dir: &Path,
    name: &str,
    ovmf_code_path: &Path,
) -> Result<Template, VmError> {
    let ValidatedManifest {
        root_dir,
        root,
        manifest,
        image_digest,
    } = load_validated_manifest(templates_dir, name)?;
    let boot = resolve_boot(
        name,
        &root_dir,
        &root,
        &manifest.sha256,
        manifest.os,
        manifest.boot,
        ovmf_code_path,
    )?;
    Ok(Template {
        os: manifest.os,
        boot,
        image_digest,
    })
}

fn sha256_file(mut file: File) -> io::Result<(String, u64)> {
    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    let mut bytes = 0u64;
    loop {
        let read = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        ctx.update(&buf[..read]);
        bytes = bytes.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((hex, bytes))
}

/// Validates `<templates_dir>/<name>/manifest.json` and rehashes every file listed in `sha256`
/// against its declared digest.
pub fn verify_template(templates_dir: &Path, name: &str) -> Result<TemplateVerification, VmError> {
    let ValidatedManifest {
        root_dir,
        root,
        manifest,
        image_digest,
    } = load_validated_manifest(templates_dir, name)?;
    let _boot = resolve_boot(
        name,
        &root_dir,
        &root,
        &manifest.sha256,
        manifest.os,
        manifest.boot,
        Path::new(""),
    )?;

    let mut files = Vec::with_capacity(manifest.sha256.len());
    let mut total_bytes = 0u64;
    let mut all_ok = true;
    for (key, expected_hex) in &manifest.sha256 {
        let file = open_confined_regular_file(&root_dir, name, key)?;
        let (actual_sha256, bytes) = sha256_file(file)
            .map_err(|source| template_io_error(name, key, "read template file", source))?;
        let expected_sha256 = expected_hex.to_ascii_lowercase();
        let ok = actual_sha256 == expected_sha256;
        all_ok &= ok;
        total_bytes = total_bytes.saturating_add(bytes);
        files.push(TemplateFileVerification {
            path: key.clone(),
            expected_sha256,
            actual_sha256,
            bytes,
            ok,
        });
    }

    Ok(TemplateVerification {
        name: name.to_owned(),
        dir: root,
        os: manifest.os,
        image_digest,
        files,
        total_bytes,
        ok: all_ok,
    })
}
