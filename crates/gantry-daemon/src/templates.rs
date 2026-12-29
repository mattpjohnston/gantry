//! Named VM templates written by `scripts/images/prepare-*-template.sh`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use gantry_vm::{BootSpec, GuestOs, VmError};
use serde::Deserialize;

const SCHEMA_V1: &str = "gantry.template/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pub os: GuestOs,
    pub boot: BootSpec,
    /// The manifest's own SHA-256 entries, sorted by path. The files are not hashed again.
    pub image_digest: String,
}

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    os: GuestOs,
    boot: ManifestBoot,
    sha256: BTreeMap<String, String>,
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

/// Loads `<templates_dir>/<name>/manifest.json`. Fails if a boot file has no digest or lies outside
/// the template directory, directly or through a symlink. The template directory and its manifest must
/// not be symlinks themselves.
pub fn load_template(
    templates_dir: &Path,
    name: &str,
    ovmf_code_path: &Path,
) -> Result<Template, VmError> {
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
    let digests = &manifest.sha256;
    if let Some((path, _)) = digests
        .iter()
        .find(|(_, hex)| hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid(name, format!("bad SHA-256 digest for `{path}`")));
    }
    let file = |relative: PathBuf| {
        resolve(&root, digests, &relative, false).map_err(|problem| invalid(name, problem))
    };
    let dir = |relative: PathBuf| {
        resolve(&root, digests, &relative, true).map_err(|problem| invalid(name, problem))
    };
    let boot = match manifest.boot {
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
            hyperv_enlightenments: manifest.os == GuestOs::Windows,
        },
    };
    let entries: Vec<_> = digests
        .iter()
        .map(|(path, hex)| format!("{path}=sha256:{}", hex.to_ascii_lowercase()))
        .collect();
    Ok(Template {
        os: manifest.os,
        boot,
        image_digest: entries.join(","),
    })
}
