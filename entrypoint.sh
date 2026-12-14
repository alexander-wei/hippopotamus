#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
    printf 'entrypoint: %s\n' "$1" >&2
    exit 1
}

: "${SSH_USER:?SSH_USER must name the non-root SSH account}"
: "${SSH_AUTHORIZED_KEYS_FILE:?SSH_AUTHORIZED_KEYS_FILE must point to the authorized-keys secret}"
: "${SSH_PASSWORD_FILE:?SSH_PASSWORD_FILE must point to the SSH password secret}"
: "${ADMIN_PASSWORD:?ADMIN_PASSWORD must configure the admin service separately from SSH credentials}"
[[ -n "${ADMIN_PASSWORD//[[:space:]]/}" ]] || fail 'ADMIN_PASSWORD must not be blank'

if [[ ! "$SSH_USER" =~ ^[a-z_][a-z0-9_-]{0,30}$ || "$SSH_USER" == root ]]; then
    fail 'SSH_USER must be a valid non-root Linux account name'
fi

ssh_password_auth="${SSH_PASSWORD_AUTH:-false}"
case "$ssh_password_auth" in
    true|false) ;;
    *) fail 'SSH_PASSWORD_AUTH must be either true or false' ;;
esac

ssh_sudo="${SSH_SUDO:-false}"
case "$ssh_sudo" in
    true|false) ;;
    *) fail 'SSH_SUDO must be either true or false' ;;
esac

[[ -r "$SSH_AUTHORIZED_KEYS_FILE" && -s "$SSH_AUTHORIZED_KEYS_FILE" ]] || fail 'authorized-keys secret is missing, unreadable, or empty'
if [[ "$ssh_password_auth" == true ]]; then
    [[ -r "$SSH_PASSWORD_FILE" && -s "$SSH_PASSWORD_FILE" ]] || fail 'SSH password secret is missing, unreadable, or empty'
fi

if ! getent passwd "$SSH_USER" >/dev/null; then
    useradd --create-home --user-group --shell /opt/go_build_hippopotamus_cmd_shell "$SSH_USER"
fi

ssh_uid="$(id -u "$SSH_USER")"
ssh_gid="$(id -g "$SSH_USER")"
[[ "$ssh_uid" =~ ^[0-9]+$ && "$ssh_uid" -ne 0 ]] || fail 'SSH_USER must resolve to a non-root account'
home_dir="$(getent passwd "$SSH_USER" | cut -d: -f6)"
[[ "$home_dir" == /* ]] || fail 'could not determine the SSH account home directory'
if [[ ! -d "$home_dir" ]]; then
    install -d -m 0750 -o "$ssh_uid" -g "$ssh_gid" "$home_dir"
fi

# Preserve the default relative DB path and let the SSH account write it even
# though the admin process keeps the container's inherited UID.
db_path="$home_dir/hippopotamus.db"
[[ ! -L "$db_path" ]] || fail 'database path must not be a symlink'
touch "$db_path"
chown "$ssh_uid:$ssh_gid" "$db_path"
chmod 0660 "$db_path"

install -d -m 0700 -o "$ssh_uid" -g "$ssh_gid" "$home_dir/.ssh"
install -m 0600 -o "$ssh_uid" -g "$ssh_gid" "$SSH_AUTHORIZED_KEYS_FILE" "$home_dir/.ssh/authorized_keys"
ssh-keygen -lf "$home_dir/.ssh/authorized_keys" >/dev/null 2>&1 || fail 'authorized-keys secret contains no valid SSH public keys'

if [[ "$ssh_password_auth" == true ]]; then
    ssh_password="$(< "$SSH_PASSWORD_FILE")"
    [[ -n "$ssh_password" && "$ssh_password" != *$'\n'* && "$ssh_password" != *$'\r'* ]] || fail 'SSH password secret must contain one non-empty line'
    ssh_password_size="$(wc -c < "$SSH_PASSWORD_FILE")"
    (( ssh_password_size <= 4096 )) || fail 'SSH password secret must be at most 4096 bytes'
else
    # Keep the Unix account usable for public-key authentication without a known password.
    ssh_password="$(openssl rand -hex 32)"
fi
printf '%s:%s\n' "$SSH_USER" "$ssh_password" | chpasswd
unset ssh_password

if [[ "$ssh_sudo" == true ]]; then
    usermod -aG sudo "$SSH_USER"
    printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$SSH_USER" > "/etc/sudoers.d/$SSH_USER"
    chmod 0440 "/etc/sudoers.d/$SSH_USER"
    visudo -cf "/etc/sudoers.d/$SSH_USER" >/dev/null
fi

if [[ "$ssh_password_auth" == true ]]; then
    sshd_password_auth=yes
else
    sshd_password_auth=no
fi

install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/00-hippopotamus.conf <<EOF
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication $sshd_password_auth
KbdInteractiveAuthentication no
EOF
chmod 0644 /etc/ssh/sshd_config.d/00-hippopotamus.conf
/usr/sbin/sshd -t || fail 'OpenSSH configuration validation failed'

sg "$SSH_USER" -c "cd '$home_dir' && exec /opt/go_build_hippopotamus_cmd_admin --admin-password \"\$ADMIN_PASSWORD\" --listen \"\${HIPPO_ADMIN_ADDR:-0.0.0.0:8081}\"" &

exec "$@"
