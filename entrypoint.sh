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

quarantine_port_start="${HIPPO_QUARANTINE_PORT_START:-49152}"
quarantine_port_end="${HIPPO_QUARANTINE_PORT_END:-49251}"
[[ "$quarantine_port_start" =~ ^[0-9]+$ && "$quarantine_port_end" =~ ^[0-9]+$ ]] || fail 'quarantine port range must contain decimal port numbers'
quarantine_port_start_number=$((10#$quarantine_port_start))
quarantine_port_end_number=$((10#$quarantine_port_end))
(( quarantine_port_start_number >= 1 && quarantine_port_end_number <= 65535 && quarantine_port_end_number >= quarantine_port_start_number )) || fail 'quarantine port range must be between 1 and 65535'
(( quarantine_port_end_number - quarantine_port_start_number + 1 >= 100 )) || fail 'quarantine port range must contain at least 100 ports'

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

# Pass SSH-only runtime settings through a wrapper because sshd does not forward
# arbitrary daemon environment variables to the login shell.
cat > /opt/hippopotamus-login-shell <<EOF
#!/usr/bin/env bash
export SQLITE_DB_PATH='$home_dir/hippopotamus.db'
export HIPPO_QUARANTINE_PORT_START='$quarantine_port_start_number'
export HIPPO_QUARANTINE_PORT_END='$quarantine_port_end_number'
exec /opt/go_build_hippopotamus_cmd_shell "\$@"
EOF
chmod 0755 /opt/hippopotamus-login-shell
usermod --shell /opt/hippopotamus-login-shell "$SSH_USER"

admin_addr="${HIPPO_ADMIN_ADDR:-127.0.0.1:8081}"
runuser --preserve-environment -u "$SSH_USER" -- /opt/go_build_hippopotamus_cmd_admin \
    --admin-password "$ADMIN_PASSWORD" \
    --listen "$admin_addr" \
    --db "$home_dir/hippopotamus.db" &

cd "$home_dir"
exec "$@"
