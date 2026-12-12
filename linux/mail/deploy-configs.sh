#!/usr/bin/env bash
#
# deploy-configs.sh - Download configs.tar and install it onto an Ubuntu mail server.
#
# Usage:
#   sudo ./deploy-configs.sh                # download from GitHub (master)
#   sudo ./deploy-configs.sh ./configs.tar  # use a local tarball instead
#   CONFIGS_URL=https://... sudo ./deploy-configs.sh
#
# What it does:
#   1. Fetches configs.tar (or uses the local path given) into a private temp dir.
#   2. Backs up every file it is about to overwrite to /root/config-backups/<timestamp>/.
#   3. Installs each file with sane owner/mode (the tarball ships everything 0777).
#   4. Validates sshd / postfix / dovecot configs. A file that fails validation is
#      rolled back from the backup so you don't lock yourself out.
#   5. Restarts the affected services.
#
# Tarball layout -> destination:
#   dovecot/dovecot.conf       -> /etc/dovecot/dovecot.conf
#   hosts                      -> /etc/hosts
#   pam.d/dovecot              -> /etc/pam.d/dovecot
#   postfix/main.cf            -> /etc/postfix/main.cf
#   postfix/master.cf          -> /etc/postfix/master.cf
#   roundcube/config.inc.php   -> <roundcube root>/config/config.inc.php
#                                 (root = /opt/roundcube or /opt/roundcubemail)
#   ssh/sshd_config            -> /etc/ssh/sshd_config
#   sssd/sssd.conf             -> /etc/sssd/sssd.conf

set -euo pipefail

CONFIGS_URL="${CONFIGS_URL:-https://raw.githubusercontent.com/UWStout-CCDC/CCDC-scripts/master/linux/mail/configs.tar}"
BACKUP_DIR="/root/config-backups/$(date +%Y%m%d-%H%M%S)"
WEB_GROUP="www-data"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log()  { printf '\e[32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[33m[!]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

# Copy the live file into the backup tree, preserving its path and metadata.
backup_file() {
    local dest="$1"
    [[ -e "$dest" ]] || return 0
    mkdir -p "$BACKUP_DIR$(dirname "$dest")"
    cp -a "$dest" "$BACKUP_DIR$dest"
}

# Put a backed-up file back (used when validation fails).
restore_file() {
    local dest="$1"
    if [[ -e "$BACKUP_DIR$dest" ]]; then
        cp -a "$BACKUP_DIR$dest" "$dest"
        warn "Restored $dest from backup"
    else
        warn "No backup of $dest to restore; leaving new file in place"
    fi
}

# install_cfg <relative src in tarball> <dest> <mode> <owner> <group>
install_cfg() {
    local src="$WORK_DIR/$1" dest="$2" mode="$3" owner="$4" group="$5"
    if [[ ! -f "$src" ]]; then
        warn "$1 not in tarball, skipping"
        return 0
    fi
    backup_file "$dest"
    install -D -m "$mode" -o "$owner" -g "$group" "$src" "$dest"
    log "Installed $dest ($mode $owner:$group)"
}

# Find the Roundcube install root.
find_roundcube() {
    local d
    for d in /opt/roundcube /opt/roundcubemail; do
        [[ -d "$d" ]] && { echo "$d"; return 0; }
    done
    return 1
}

# Restart a service only if it is installed.
restart_svc() {
    local svc="$1"
    if systemctl cat "${svc}.service" &>/dev/null; then
        systemctl restart "$svc" && log "Restarted $svc" || warn "Failed to restart $svc (check: journalctl -u $svc)"
    fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
[[ $EUID -eq 0 ]] || die "Run as root"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
TARBALL="$WORK_DIR/configs.tar"

# 1. Get the tarball
if [[ $# -ge 1 ]]; then
    [[ -f "$1" ]] || die "Local tarball $1 not found"
    cp "$1" "$TARBALL"
    log "Using local tarball $1"
else
    log "Downloading $CONFIGS_URL"
    if command -v curl &>/dev/null; then
        curl -fsSL "$CONFIGS_URL" -o "$TARBALL"
    elif command -v wget &>/dev/null; then
        wget -q "$CONFIGS_URL" -O "$TARBALL"
    else
        die "Need curl or wget"
    fi
fi

tar -tf "$TARBALL" &>/dev/null || die "Downloaded file is not a valid tar archive"
# --no-same-owner/permissions: don't trust ownership/modes from the archive.
tar -xf "$TARBALL" -C "$WORK_DIR" --no-same-owner --no-same-permissions
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
log "Backups -> $BACKUP_DIR"

# 2. Install system configs
install_cfg hosts                /etc/hosts                0644 root root
install_cfg ssh/sshd_config      /etc/ssh/sshd_config      0600 root root
install_cfg pam.d/dovecot        /etc/pam.d/dovecot        0644 root root
install_cfg dovecot/dovecot.conf /etc/dovecot/dovecot.conf 0644 root root
install_cfg postfix/main.cf      /etc/postfix/main.cf      0644 root root
install_cfg postfix/master.cf    /etc/postfix/master.cf    0644 root root
# sssd refuses to start unless sssd.conf is root-owned 0600
install_cfg sssd/sssd.conf       /etc/sssd/sssd.conf       0600 root root

# 3. Roundcube (holds DB creds, so readable by the web server group only)
if RC_ROOT="$(find_roundcube)"; then
    getent group "$WEB_GROUP" &>/dev/null || WEB_GROUP=root
    install_cfg roundcube/config.inc.php "$RC_ROOT/config/config.inc.php" 0640 root "$WEB_GROUP"
else
    warn "Roundcube not found in /opt/roundcube or /opt/roundcubemail, skipping its config"
fi

# 4. Validate; roll back anything broken so services still come up
if command -v sshd &>/dev/null && ! sshd -t; then
    warn "sshd_config failed validation"
    restore_file /etc/ssh/sshd_config
fi

if command -v postfix &>/dev/null && ! postfix check; then
    warn "postfix config failed validation"
    restore_file /etc/postfix/main.cf
    restore_file /etc/postfix/master.cf
fi

if command -v doveconf &>/dev/null && ! doveconf -n &>/dev/null; then
    warn "dovecot.conf failed validation"
    restore_file /etc/dovecot/dovecot.conf
fi

# 5. Restart services (Ubuntu names the SSH unit "ssh")
restart_svc ssh
restart_svc sssd
restart_svc postfix
restart_svc dovecot
restart_svc apache2
restart_svc nginx
# Ubuntu versions the FPM unit (php8.1-fpm, php8.3-fpm, ...)
for fpm in $(systemctl list-unit-files 'php*-fpm.service' --no-legend 2>/dev/null | awk '{print $1}'); do
    restart_svc "${fpm%.service}"
done

log "Done. Previous configs saved in $BACKUP_DIR"
