#!/usr/bin/env bash
set -euo pipefail

source_dir=/var/lib/libvirt/images/windows-vm

usage() {
  cat <<'HELP'
Usage: prepare-windows-template.sh --output DIR
       prepare-windows-template.sh --help

Copy the Windows base disk, NVRAM, and TPM state into a new directory
whose parent belongs to you. The originals are read-only. Set TMPDIR
to a directory with room for the copies. If the originals require
elevated access, the script uses sudo -n to read them.

manifest.json records SHA-256 digests for the copies and installer.
Run windows-install-agent.ps1 inside a guest booted from writable
clones. See Get-Help .\windows-install-agent.ps1 -Detailed for setup.
HELP
}

fail() { printf '%s\n' "$*" >&2; exit 1; }

output=
while (($#)); do
  case "$1" in
    --output) [[ -n ${2:-} ]] || fail 'Pass a directory to --output.'; output=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "Unknown argument $1. See --help." ;;
  esac
done
[[ -n $output ]] || fail 'Pass --output. See --help.'
output=$(realpath -m -- "$output")
[[ $output != /tmp && $output != /tmp/* && $output != /var/lib/libvirt/images && $output != /var/lib/libvirt/images/* ]] ||
  fail 'Choose an output directory outside /tmp and /var/lib/libvirt/images.'
parent=$(dirname -- "$output")
[[ -d $parent && -O $parent && -w $parent && ! -e $output ]] ||
  fail 'Choose a new output directory under a writable directory you own.'
tmp=$(realpath -e -- "${TMPDIR:?Set TMPDIR to a staging directory outside /tmp.}")
[[ $tmp != /tmp && $tmp != /tmp/* && $tmp != /var/lib/libvirt/images && $tmp != /var/lib/libvirt/images/* ]] ||
  fail 'Choose TMPDIR outside /tmp and /var/lib/libvirt/images.'

umask 077
work=$(mktemp -d -- "$tmp/gantry-windows.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
staged=$work/output
mkdir -- "$staged"

for file in base.qcow2 base-nvram.qcow2; do
  if [[ -r $source_dir/$file ]]; then
    cp --reflink=auto --sparse=always -- "$source_dir/$file" "$staged/$file"
  else
    sudo -n cat -- "$source_dir/$file" | dd bs=4M iflag=fullblock conv=sparse status=none of="$staged/$file"
  fi
  qemu-img info -f qcow2 --output=json "$staged/$file" |
    jq -e '(has("backing-filename") or (.["format-specific"].data["data-file"] != null)) | not' >/dev/null ||
    fail "Use a standalone $file."
done

# Keep the privileged process on the read side of the copy.
tpm_archive=(--create --file=- --directory "$source_dir" -- base-tpm)
if ! tar "${tpm_archive[@]}" >"$work/tpm.tar"; then
  sudo -n tar "${tpm_archive[@]}" | cat >"$work/tpm.tar"
fi
tar --extract --no-same-owner --no-same-permissions --file="$work/tpm.tar" --directory "$staged"
install -m 0644 -- "$(dirname -- "$0")/windows-install-agent.ps1" "$staged/windows-install-agent.ps1"

(
  cd -- "$staged"
  [[ -z $(find base-tpm ! -type f ! -type d -print -quit) ]] ||
    fail 'Expected only files and directories in base-tpm.'
  tpm_state=$(find base-tpm -type f -name tpm2-00.permall -print)
  [[ -n $tpm_state && $tpm_state != *$'\n'* ]] || fail 'Expected one TPM 2.0 state in base-tpm.'
  tpm_dir=$(dirname -- "$tpm_state")
  find base.qcow2 base-nvram.qcow2 base-tpm windows-install-agent.ps1 -type f -print0 |
    LC_ALL=C sort -z |
    while IFS= read -r -d '' file; do
      digest=$(sha256sum <"$file")
      jq -n --arg path "$file" --arg sha "${digest%% *}" '{key: $path, value: $sha}'
    done |
    jq -s --arg tpm "$tpm_dir" '{
      schema: "gantry.template/v1",
      os: "windows",
      boot: {
        kind: "qemu-uefi",
        base_disk_path: "base.qcow2",
        base_nvram_path: "base-nvram.qcow2",
        base_tpm_dir: $tpm,
        secure_boot: true
      },
      installer_path: "windows-install-agent.ps1",
      sha256: from_entries
    }' >manifest.json
)

mv --no-clobber -T -- "$staged" "$output"
[[ ! -e $staged ]] || fail "Output already exists at $output."
printf 'Prepared %s\n' "$output"
