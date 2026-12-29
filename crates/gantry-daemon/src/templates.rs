//! Named VM templates written by `scripts/images/prepare-*-template.sh`.

use std::collections::BTreeMap;
use std::fs;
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

/// Loads `<templates_dir>/<name>/manifest.json`. Fails if a boot file has no digest or lies outside
/// the template directory, directly or through a symlink.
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
    let root = fs::canonicalize(templates_dir.join(name)).map_err(|err| invalid(name, err))?;
    let raw = fs::read(root.join("manifest.json"))
        .map_err(|err| invalid(name, format!("manifest.json: {err}")))?;
    let manifest: Manifest = serde_json::from_slice(&raw)
        .map_err(|err| invalid(name, format!("manifest.json: {err}")))?;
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
    let resolve = |relative: PathBuf| {
        let confined = relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
        let path = fs::canonicalize(root.join(&relative))
            .map_err(|err| invalid(name, format!("{}: {err}", relative.display())))?;
        if !confined || path == root || !path.starts_with(&root) {
            let problem = format!("{} is outside the template", relative.display());
            return Err(invalid(name, problem));
        }
        // A directory is covered by the digests of the files in it.
        if !digests
            .keys()
            .any(|key| Path::new(key).starts_with(&relative))
        {
            let problem = format!("{} has no SHA-256 digest", relative.display());
            return Err(invalid(name, problem));
        }
        Ok(path)
    };
    let boot = match manifest.boot {
        ManifestBoot::LinuxDirect {
            kernel_path,
            initramfs_path,
            base_rootfs_path,
            extra_cmdline,
        } => BootSpec::LinuxDirect {
            kernel_path: resolve(kernel_path)?,
            initramfs_path: initramfs_path.map(resolve).transpose()?,
            base_rootfs_path: resolve(base_rootfs_path)?,
            extra_cmdline,
        },
        ManifestBoot::QemuUefi {
            base_disk_path,
            base_nvram_path,
            base_tpm_dir,
            secure_boot,
        } => BootSpec::QemuUefi {
            base_disk_path: resolve(base_disk_path)?,
            ovmf_code_path: ovmf_code_path.to_owned(),
            base_nvram_path: resolve(base_nvram_path)?,
            base_tpm_dir: base_tpm_dir.map(resolve).transpose()?,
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
