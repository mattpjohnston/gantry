#!/usr/bin/env bash
set -euo pipefail

source_dir=/var/lib/libvirt/images/linux-vm

usage() {
  cat <<'HELP'
Usage: prepare-linux-template.sh --output DIR --agent FILE [--dry-run]
       prepare-linux-template.sh --help

Prepare a Cloud Hypervisor template from linux-vm/base.qcow2. The
source image is read-only. DIR must be new and its parent must
belong to you. Set TMPDIR to a directory with room for the staged
image and root filesystem.

Build FILE with this command.
  cargo build --release --locked -p gantry-guest-agent --target x86_64-unknown-linux-musl
The template starts the agent on vsock port 52000 at boot.

Use rootfs.raw, vmlinuz, and initrd.img from DIR for LinuxDirect.
manifest.json records their SHA-256 digests. A dry run prints the
planned work without opening the source.
HELP
}

fail() { printf '%s\n' "$*" >&2; exit 1; }

output='' agent='' dry_run=false
while (($#)); do
  case "$1" in
    --output) [[ -n ${2:-} ]] || fail 'Pass a directory to --output.'; output=$2; shift 2 ;;
    --agent) [[ -n ${2:-} ]] || fail 'Pass an executable to --agent.'; agent=$2; shift 2 ;;
    --dry-run) dry_run=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "Unknown argument $1. See --help." ;;
  esac
done
[[ -n $output && -n $agent ]] || fail 'Pass --output and --agent. See --help.'
output=$(realpath -m -- "$output")
[[ $output != /tmp && $output != /tmp/* && $output != /var/lib/libvirt/images && $output != /var/lib/libvirt/images/* ]] ||
  fail 'Choose an output directory outside /tmp and /var/lib/libvirt/images.'
if $dry_run; then
  printf 'Read %s/base.qcow2.\nInstall %s in the staged copy.\nWrite a raw ext4 root filesystem, kernel, initrd, and manifest to %s.\n' \
    "$source_dir" "$agent" "$output"
  exit 0
fi

parent=$(dirname -- "$output")
[[ -d $parent && -O $parent && -w $parent && ! -e $output ]] ||
  fail 'Choose a new output directory under a writable directory you own.'
tmp=$(realpath -e -- "${TMPDIR:?Set TMPDIR to a staging directory outside /tmp.}")
[[ $tmp != /tmp && $tmp != /tmp/* && $tmp != /var/lib/libvirt/images && $tmp != /var/lib/libvirt/images/* ]] ||
  fail 'Choose TMPDIR outside /tmp and /var/lib/libvirt/images.'

elf=$(LC_ALL=C readelf --file-header --program-headers --dynamic -- "$agent")
[[ $elf == *'Advanced Micro Devices X86-64'* && $elf != *INTERP* && $elf != *'(NEEDED)'* ]] ||
  fail 'Supply a statically linked x86-64 guest agent.'
umask 077
work=$(mktemp -d -- "$tmp/gantry-linux.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work" LIBGUESTFS_TMPDIR="$work" LIBGUESTFS_CACHEDIR="$work" LIBGUESTFS_BACKEND=direct
staged=$work/output
mkdir -- "$staged"

# Work on a standalone copy. Only open the original to read its bytes.
image=$work/base.qcow2
if [[ -r $source_dir/base.qcow2 ]]; then
  cp --reflink=auto --sparse=always -- "$source_dir/base.qcow2" "$image"
else
  sudo -n cat -- "$source_dir/base.qcow2" | dd bs=4M iflag=fullblock conv=sparse status=none of="$image"
fi
qemu-img info -f qcow2 --output=json "$image" |
  jq -e '(has("backing-filename") or (.["format-specific"].data["data-file"] != null)) | not' >/dev/null ||
  fail 'Use a standalone Linux base.qcow2.'

root=$(guestfish --ro --format=qcow2 -a "$image" run : inspect-os)
[[ $root =~ ^/dev/[[:alnum:]_/-]+$ ]] || fail 'Expected one Linux root device.'
install -m 0755 -- "$agent" "$work/gantry-guest-agent"
cat >"$work/gantry-guest-agent.service" <<'UNIT'
[Unit]
Description=Gantry guest agent
After=systemd-modules-load.service

[Service]
ExecStartPre=modprobe vsock
ExecStartPre=modprobe vmw_vsock_virtio_transport
ExecStart=/usr/local/bin/gantry-guest-agent --transport vsock --port 52000
Restart=on-failure
RestartSec=1

[Install]
WantedBy=multi-user.target
UNIT

cat >"$work/prepare-guest" <<'GUEST'
#!/bin/sh
set -eu
kernel=$(find /boot -maxdepth 1 -type f -name 'vmlinuz-*' -printf '%f\n' | sort -V | tail -n 1)
[ -n "$kernel" ] || { echo 'No installed kernel in /boot.' >&2; exit 1; }
version=${kernel#vmlinuz-}
for module in virtio_pci virtio_blk ext4 vsock vmw_vsock_virtio_transport; do
  modprobe --set-version "$version" --show-depends "$module" >/dev/null
  printf '%s\n' "$module" >> /etc/initramfs-tools/modules
done
printf 'RESUME=none\n' > /etc/initramfs-tools/conf.d/zz-gantry-resume
printf 'uninitialized\n' > /etc/machine-id
rm -f /etc/ssh/ssh_host_*_key*
mkdir -p /etc/systemd/system/ssh.service.d
{
  printf '[Service]\nExecStartPre=\n'
  printf "ExecStartPre=/bin/sh -c 'ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 || ssh-keygen -A'\n"
  for unit in /usr/lib/systemd/system/ssh.service /lib/systemd/system/ssh.service; do
    if [ -f "$unit" ]; then
      grep '^ExecStartPre=' "$unit" || true
      break
    fi
  done
} > /etc/systemd/system/ssh.service.d/10-gantry-hostkeys.conf
chmod 0644 /etc/systemd/system/ssh.service.d/10-gantry-hostkeys.conf
# Defense-in-depth guest sshd policy: loopback-only and all forwarding disabled.
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/00-gantry-hardening.conf <<'SSHD'
# Gantry defense-in-depth guest sshd policy (loopback-only, forwarding disabled).
AddressFamily inet
ListenAddress 127.0.0.1
Port 22
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
DisableForwarding yes
X11Forwarding no
GatewayPorts no
PermitTunnel no
SSHD
chmod 0644 /etc/ssh/sshd_config.d/00-gantry-hardening.conf
[ -f /etc/ssh/sshd_config ] || { echo 'Missing /etc/ssh/sshd_config.' >&2; exit 1; }
first_active=$(awk '/^[[:space:]]*($|#)/ { next } { print; exit }' /etc/ssh/sshd_config)
if ! printf '%s\n' "$first_active" |
  grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf([[:space:]]|$)'; then
  tmp_sshd_cfg=$(mktemp /etc/ssh/sshd_config.XXXXXX)
  {
    printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n'
    cat /etc/ssh/sshd_config
  } > "$tmp_sshd_cfg"
  chmod 0644 "$tmp_sshd_cfg"
  mv -f "$tmp_sshd_cfg" /etc/ssh/sshd_config
fi
for sock in ssh.socket sshd.socket; do
  if [ -f "/usr/lib/systemd/system/$sock" ] || [ -f "/lib/systemd/system/$sock" ]; then
    mkdir -p "/etc/systemd/system/${sock}.d"
    cat > "/etc/systemd/system/${sock}.d/10-gantry-loopback.conf" <<'SOCKET'
[Socket]
ListenStream=
ListenStream=127.0.0.1:22
SOCKET
    chmod 0644 "/etc/systemd/system/${sock}.d/10-gantry-loopback.conf"
  fi
done
# Iteratively audit sshd_config and included files for Match blocks weakening forwarding policy.
audit_queue=$(mktemp)
audit_seen=$(mktemp)
audit_next=''
audit_rows=''
cleanup_audit_files() {
  rm -f -- "$audit_queue" "$audit_seen" "$audit_next" "$audit_rows"
}
trap cleanup_audit_files EXIT
printf '0\t/etc/ssh/sshd_config\n' > "$audit_queue"
while [ -s "$audit_queue" ]; do
  audit_next=$(mktemp)
  while IFS="$(printf '\t')" read -r audit_in_match audit_file; do
    [ -f "$audit_file" ] || continue
    audit_key="${audit_in_match}:${audit_file}"
    if grep -Fxq -- "$audit_key" "$audit_seen"; then
      continue
    fi
    printf '%s\n' "$audit_key" >> "$audit_seen"
    audit_out=$(awk '
      {
        line = $0
        sub(/^[[:space:]]+/, "", line)
        if (line == "" || substr(line, 1, 1) == "#") next
        key = line
        if (match(key, /[[:space:]=]/)) {
          val = substr(line, RSTART)
          key = substr(line, 1, RSTART - 1)
          sub(/^[[:space:]]*=?[[:space:]]*/, "", val)
          sub(/[[:space:]]+#.*$/, "", val)
          sub(/[[:space:]]+$/, "", val)
        } else {
          val = ""
        }
        lkey = tolower(key)
        lval = tolower(val)
        if (lval ~ /^".*"$/) {
          lval = substr(lval, 2, length(lval) - 2)
        }
        if (lkey == "match") {
          in_match = 1
          next
        }
        if (lkey == "include") {
          print "INCLUDE\t" in_match "\t" val
          next
        }
        if (in_match) {
          if (lkey ~ /^(allowtcpforwarding|allowagentforwarding|allowstreamlocalforwarding|x11forwarding|gatewayports|permittunnel)$/ && lval != "no") {
            print "BAD\t" lkey "\t" val
          }
          if (lkey == "disableforwarding" && lval != "yes") {
            print "BAD\t" lkey "\t" val
          }
        }
      }
    ' in_match="$audit_in_match" "$audit_file")
    if [ -n "$audit_out" ]; then
      audit_rows=$(mktemp)
      printf '%s\n' "$audit_out" > "$audit_rows"
      while IFS="$(printf '\t')" read -r tag col1 col2; do
        if [ "$tag" = "BAD" ]; then
          echo "Guest sshd_config Match block in $audit_file weakens $col1 to $col2." >&2
          exit 1
        fi
        if [ "$tag" = "INCLUDE" ]; then
          set -f
          # shellcheck disable=SC2086
          set -- $col2
          set +f
          for pat in "$@"; do
            case "$pat" in
              /*) abs_pat="$pat" ;;
              *) abs_pat="/etc/ssh/$pat" ;;
            esac
            for inc_file in $abs_pat; do
              [ -f "$inc_file" ] || continue
              printf '%s\t%s\n' "$col1" "$inc_file" >> "$audit_next"
            done
          done
        fi
      done < "$audit_rows"
      rm -f -- "$audit_rows"
    fi
  done < "$audit_queue"
  mv -f "$audit_next" "$audit_queue"
done
cleanup_audit_files
trap - EXIT
ssh_check_dir=$(mktemp -d)
created_run_sshd=0
cleanup_ssh_check() {
  rm -rf -- "$ssh_check_dir"
  if [ "$created_run_sshd" -eq 1 ]; then
    rmdir /run/sshd 2>/dev/null || true
  fi
}
trap cleanup_ssh_check EXIT
if [ ! -d /run/sshd ]; then
  mkdir -p /run/sshd
  chmod 0755 /run/sshd
  created_run_sshd=1
fi
ssh-keygen -q -t ed25519 -N '' -f "$ssh_check_dir/host_ed25519_key"
check_users='root'
if [ -f /etc/passwd ]; then
  extra_users=$(awk -F: '
    $7 != "" && $7 !~ /(\/(nologin|false|sync))$/ && $1 != "root" { print $1 }
  ' /etc/passwd | sort -u)
  if [ -n "$extra_users" ]; then
    check_users=$(printf '%s\n%s\n' "$check_users" "$extra_users" | sort -u)
  fi
fi
for check_user in $check_users; do
  sshd_effective=$(sshd -T -C "user=${check_user},host=localhost,addr=127.0.0.1" \
    -o "HostKey=$ssh_check_dir/host_ed25519_key")
  printf '%s\n' "$sshd_effective" | awk '
    /^listenaddress / {
      seen = 1
      if ($2 != "127.0.0.1:22") {
        bad = 1
      }
    }
    END { exit (seen && !bad) ? 0 : 1 }
  ' || {
    echo "Guest sshd_config failed loopback-only ListenAddress verification for user $check_user." >&2
    exit 1
  }
  printf '%s\n' "$sshd_effective" | awk '
    /^port / {
      seen = 1
      if ($2 != "22") {
        bad = 1
      }
    }
    END { exit (seen && !bad) ? 0 : 1 }
  ' || {
    echo "Guest sshd_config failed Port 22 verification for user $check_user." >&2
    exit 1
  }
  for required_line in \
    'addressfamily inet' \
    'allowtcpforwarding no' \
    'allowagentforwarding no' \
    'allowstreamlocalforwarding no' \
    'disableforwarding yes' \
    'x11forwarding no' \
    'gatewayports no' \
    'permittunnel no'; do
    printf '%s\n' "$sshd_effective" | grep -Fxq "$required_line" || {
      echo "Guest sshd_config missing required directive for user $check_user: $required_line" >&2
      exit 1
    }
  done
done
cleanup_ssh_check
trap - EXIT
# Keep dracut from waiting for the boot partitions omitted from rootfs.raw.
if [ -d /etc/dracut.conf.d ]; then
  printf 'hostonly="no"\nhostonly_cmdline="no"\n' > /etc/dracut.conf.d/zz-gantry.conf
fi
if [ -s "/boot/initrd.img-$version" ]; then
  update-initramfs -u -k "$version"
else
  update-initramfs -c -k "$version"
fi
systemctl --root=/ enable gantry-guest-agent.service
ln -s -- "$kernel" /boot/gantry-vmlinuz
ln -s -- "initrd.img-$version" /boot/gantry-initrd

# The root image omits the boot partitions. Keep the original fstab until
# guestfish has copied out the kernel and initrd from /boot.
awk '/^[[:space:]]*#/ { print; next }
     $2 == "/" { $1 = "/dev/vda" } $2 != "/boot" && $2 != "/boot/efi" { print }' \
  /etc/fstab > /etc/gantry-fstab
GUEST
virt-customize --no-network --format qcow2 -a "$image" \
  --upload "$work/gantry-guest-agent:/usr/local/bin/gantry-guest-agent" \
  --chmod '0755:/usr/local/bin/gantry-guest-agent' \
  --upload "$work/gantry-guest-agent.service:/etc/systemd/system/gantry-guest-agent.service" \
  --chmod '0644:/etc/systemd/system/gantry-guest-agent.service' \
  --run "$work/prepare-guest"

guestfish --ro --format=qcow2 -a "$image" -i \
  download /boot/gantry-vmlinuz "$staged/vmlinuz" : \
  download /boot/gantry-initrd "$staged/initrd.img" : \
  umount-all : download "$root" - |
  dd bs=4M iflag=fullblock conv=sparse status=none of="$staged/rootfs.raw"
[[ $(dd if="$staged/vmlinuz" bs=1 skip=514 count=4 status=none) == HdrS && -s $staged/initrd.img ]] ||
  fail 'Expected an x86 bzImage kernel and its initrd.'
[[ $(blkid -p -s TYPE -o value -- "$staged/rootfs.raw") == ext4 ]] ||
  fail 'Expected an ext4 root filesystem.'
guestfish --rw --format=raw -a "$staged/rootfs.raw" -m /dev/sda \
  mv /etc/gantry-fstab /etc/fstab

(
  cd -- "$staged"
  root_digest=$(sha256sum <rootfs.raw)
  kernel_digest=$(sha256sum <vmlinuz)
  initrd_digest=$(sha256sum <initrd.img)
  jq -n --arg root "${root_digest%% *}" --arg kernel "${kernel_digest%% *}" \
    --arg initrd "${initrd_digest%% *}" '{
      schema: "gantry.template/v1",
      os: "linux",
      boot: {
        kind: "linux-direct",
        kernel_path: "vmlinuz",
        initramfs_path: "initrd.img",
        base_rootfs_path: "rootfs.raw"
      },
      sha256: {"rootfs.raw": $root, "vmlinuz": $kernel, "initrd.img": $initrd}
    }' >manifest.json
)

mv --no-clobber -T -- "$staged" "$output"
[[ ! -e $staged ]] || fail "Output already exists at $output."
printf 'Prepared %s\n' "$output"
