#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
    printf 'entrypoint: %s\n' "$1" >&2
    exit 1
}

: "${SSH_USER:?SSH_USER must name the non-root SSH account}"
: "${SSH_AUTHORIZED_KEYS_FILE:?SSH_AUTHORIZED_KEYS_FILE must point to the authorized-keys secret}"
: "${ADMIN_PASSWORD_FILE:?ADMIN_PASSWORD_FILE must point to the admin-password secret}"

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
[[ -r "$ADMIN_PASSWORD_FILE" && -s "$ADMIN_PASSWORD_FILE" ]] || fail 'admin-password secret is missing, unreadable, or empty'
admin_password="$(< "$ADMIN_PASSWORD_FILE")"
[[ -n "${admin_password//[[:space:]]/}" ]] || fail 'admin-password secret must not be blank'
admin_password_size="$(wc -c < "$ADMIN_PASSWORD_FILE")"
(( admin_password_size <= 4096 )) || fail 'admin-password secret must be at most 4096 bytes'
unset admin_password

if [[ "$ssh_password_auth" == true ]]; then
    : "${SSH_PASSWORD_FILE:?SSH_PASSWORD_FILE is required when SSH password authentication is enabled}"
    [[ -r "$SSH_PASSWORD_FILE" && -s "$SSH_PASSWORD_FILE" ]] || fail 'SSH password secret is missing, unreadable, or empty'
fi

if getent passwd "$SSH_USER" >/dev/null; then
    fail 'SSH_USER already exists in the image'
fi

useradd --create-home --user-group --shell /opt/go_build_hippopotamus_cmd_shell "$SSH_USER"
home_dir="$(getent passwd "$SSH_USER" | cut -d: -f6)"
[[ -n "$home_dir" && -d "$home_dir" ]] || fail 'could not determine the SSH account home directory'

install -d -m 0700 -o "$SSH_USER" -g "$SSH_USER" "$home_dir/.ssh"
install -m 0600 -o "$SSH_USER" -g "$SSH_USER" "$SSH_AUTHORIZED_KEYS_FILE" "$home_dir/.ssh/authorized_keys"
ssh-keygen -lf "$home_dir/.ssh/authorized_keys" >/dev/null 2>&1 || fail 'authorized-keys secret contains no valid SSH public keys'

if [[ "$ssh_password_auth" == true ]]; then
    ssh_password="$(< "$SSH_PASSWORD_FILE")"
    [[ -n "$ssh_password" && "$ssh_password" != *$'\n'* && "$ssh_password" != *$'\r'* ]] || fail 'SSH password secret must contain one non-empty line'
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

install -d -m 0700 -o "$SSH_USER" -g "$SSH_USER" /run/hippopotamus
admin_password_runtime_file=/run/hippopotamus/admin-password
install -m 0400 -o "$SSH_USER" -g "$SSH_USER" "$ADMIN_PASSWORD_FILE" "$admin_password_runtime_file"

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

export SQLITE_DB_PATH="$home_dir/hippopotamus.db"
runuser -u "$SSH_USER" -- /opt/go_build_hippopotamus_cmd_admin \
    --admin-password-file "$admin_password_runtime_file" \
    --db "$SQLITE_DB_PATH" &

cd "$home_dir"
exec "$@"
