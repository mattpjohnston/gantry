//! Named VM templates written by `scripts/images/prepare-*-template.sh`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use gantry_vm::{BootSpec, GuestOs, VmError};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};

const SCHEMA_V1: &str = "gantry.template/v1";
const HASH_CHUNK_BYTES: usize = 64 * 1024;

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

/// The `sha256` key of a path in the template, or `None` if it could lead out of it.
fn digest_key(relative: &Path) -> Option<String> {
    let parts: Option<Vec<&str>> = relative
        .components()
        .map(|part| match part {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect();
    parts
        .filter(|parts| !parts.is_empty())
        .map(|parts| parts.join("/"))
}

/// Lists the files below `dir`, whose own key is `key`. Fails if there is anything else.
fn files_below(dir: &Path, key: &str, files: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let (entry, name) = entry.map(|entry| (entry.path(), entry.file_name()))?;
        let key = format!("{key}/{}", name.to_string_lossy());
        let kind = fs::symlink_metadata(&entry)?.file_type();
        if kind.is_dir() {
            files_below(&entry, &key, files)?;
        } else if kind.is_file() {
            files.push(key);
        } else {
            return Err(io::Error::other(format!("{key} is not a regular file")));
        }
    }
    Ok(())
}

/// Resolves a path of the manifest: a file with a digest, or if `is_dir` a directory in which every
/// file has one.
fn resolve(
    root: &Path,
    digests: &BTreeMap<String, String>,
    relative: &Path,
    is_dir: bool,
) -> Result<PathBuf, String> {
    let shown = relative.display();
    let key = digest_key(relative).ok_or_else(|| format!("{shown} is outside the template"))?;
    let path = fs::canonicalize(root.join(&key)).map_err(|err| format!("{shown}: {err}"))?;
    if path == root || !path.starts_with(root) {
        return Err(format!("{shown} is outside the template"));
    }
    let mut files = Vec::new();
    if is_dir {
        files_below(&path, &key, &mut files).map_err(|err| format!("{shown}: {err}"))?;
    } else if path.is_file() {
        files.push(key);
    }
    if files.is_empty() {
        return Err(format!("{shown} has no files"));
    }
    match files.iter().find(|file| !digests.contains_key(*file)) {
        Some(file) => Err(format!("{file} has no SHA-256 digest")),
        None => Ok(path),
    }
}

fn load_validated_manifest(templates_dir: &Path, name: &str) -> Result<ValidatedManifest, VmError> {
    if !is_safe_name(name) {
        return Err(VmError::InvalidSpec(format!(
            "invalid template name {name:?}"
        )));
    }
    let dir = templates_dir.join(name);
    let meta = fs::symlink_metadata(&dir).map_err(|err| invalid(name, err))?;
    if !meta.is_dir() {
        return Err(invalid(name, "it is not a directory"));
    }
    let root = fs::canonicalize(dir).map_err(|err| invalid(name, err))?;
    let manifest_path = root.join("manifest.json");
    let in_manifest = |err: &dyn std::fmt::Display| invalid(name, format!("manifest.json: {err}"));
    let meta = fs::symlink_metadata(&manifest_path).map_err(|err| in_manifest(&err))?;
    if !meta.is_file() {
        return Err(in_manifest(&"it is not a regular file"));
    }
    let raw = fs::read(manifest_path).map_err(|err| in_manifest(&err))?;
    let manifest: Manifest = serde_json::from_slice(&raw).map_err(|err| in_manifest(&err))?;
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
        root,
        manifest,
        image_digest: entries.join(","),
    })
}

fn resolve_boot(
    name: &str,
    root: &Path,
    digests: &BTreeMap<String, String>,
    manifest_os: GuestOs,
    manifest_boot: ManifestBoot,
    ovmf_code_path: &Path,
) -> Result<BootSpec, VmError> {
    let file = |relative: PathBuf| {
        resolve(root, digests, &relative, false).map_err(|problem| invalid(name, problem))
    };
    let dir = |relative: PathBuf| {
        resolve(root, digests, &relative, true).map_err(|problem| invalid(name, problem))
    };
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
        root,
        manifest,
        image_digest,
    } = load_validated_manifest(templates_dir, name)?;
    let boot = resolve_boot(
        name,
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
        root,
        manifest,
        image_digest,
    } = load_validated_manifest(templates_dir, name)?;
    let _boot = resolve_boot(
        name,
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
        let path = match fs::canonicalize(root.join(key)) {
            Ok(path) => path,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(invalid(name, format!("{key}: {err}")));
            }
            Err(source) => {
                return Err(VmError::Io {
                    op: "canonicalize template file",
                    source,
                });
            }
        };
        if path == root || !path.starts_with(&root) {
            return Err(invalid(name, format!("{key} is outside the template")));
        }
        let meta = fs::metadata(&path).map_err(|source| VmError::Io {
            op: "stat template file",
            source,
        })?;
        if !meta.is_file() {
            return Err(invalid(name, format!("{key} is not a regular file")));
        }
        let file = File::open(&path).map_err(|source| VmError::Io {
            op: "open template file",
            source,
        })?;
        let file_meta = file.metadata().map_err(|source| VmError::Io {
            op: "stat template file",
            source,
        })?;
        if !file_meta.is_file() {
            return Err(invalid(name, format!("{key} is not a regular file")));
        }
        let (actual_sha256, bytes) = sha256_file(file).map_err(|source| VmError::Io {
            op: "read template file",
            source,
        })?;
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
