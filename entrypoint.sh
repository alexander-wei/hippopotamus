#!/usr/bin/env bash
set -Eeuo pipefail

stage=initialize

report_failure() {
    local status="$1"
    local line="$2"
    printf 'entrypoint: failure stage=%s line=%s status=%s\n' "$stage" "$line" "$status" >&2
}

on_error() {
    local status="$1"
    local line="$2"
    report_failure "$status" "$line"
    exit "$status"
}

trap 'on_error "$?" "$LINENO"' ERR

fail() {
    report_failure 1 "${BASH_LINENO[0]:-0}"
    exit 1
}

mark_stage() {
    stage="$1"
    printf 'entrypoint: stage=%s\n' "$stage" >&2
}

mark_stage validate
[[ -n "${SSH_USER:-}" ]] || fail
[[ -n "${SSH_AUTHORIZED_KEYS_FILE:-}" ]] || fail
[[ -n "${SSH_PASSWORD_FILE:-}" ]] || fail
[[ -n "${ADMIN_PASSWORD:-}" ]] || fail
[[ -n "${ADMIN_PASSWORD//[[:space:]]/}" ]] || fail
[[ "$SSH_USER" =~ ^[a-z_][a-z0-9_-]{0,30}$ && "$SSH_USER" != root ]] || fail

ssh_password_auth="${SSH_PASSWORD_AUTH:-false}"
case "$ssh_password_auth" in
    true|false) ;;
    *) fail ;;
esac

ssh_sudo="${SSH_SUDO:-false}"
case "$ssh_sudo" in
    true|false) ;;
    *) fail ;;
esac

[[ -r "$SSH_AUTHORIZED_KEYS_FILE" && -s "$SSH_AUTHORIZED_KEYS_FILE" ]] || fail
if [[ "$ssh_password_auth" == true ]]; then
    [[ -r "$SSH_PASSWORD_FILE" && -s "$SSH_PASSWORD_FILE" ]] || fail
fi

mark_stage account
if ! getent passwd "$SSH_USER" >/dev/null; then
    useradd --create-home --user-group --shell /opt/go_build_hippopotamus_cmd_shell "$SSH_USER"
fi

mark_stage home
ssh_uid="$(id -u "$SSH_USER")"
ssh_gid="$(id -g "$SSH_USER")"
[[ "$ssh_uid" =~ ^[0-9]+$ && "$ssh_uid" -ne 0 ]] || fail
home_dir="$(getent passwd "$SSH_USER" | cut -d: -f6)"
[[ "$home_dir" == /* ]] || fail
if [[ ! -d "$home_dir" ]]; then
    install -d -m 0750 -o "$ssh_uid" -g "$ssh_gid" "$home_dir"
fi

# Preserve the default relative DB path and let the SSH account write it even
# though the admin process keeps the container's inherited UID.
db_path="$home_dir/hippopotamus.db"
[[ ! -L "$db_path" ]] || fail
touch "$db_path"
chown "$ssh_uid:$ssh_gid" "$db_path"
chmod 0660 "$db_path"

mark_stage ssh-credentials
install -d -m 0700 -o "$ssh_uid" -g "$ssh_gid" "$home_dir/.ssh"
install -m 0600 -o "$ssh_uid" -g "$ssh_gid" "$SSH_AUTHORIZED_KEYS_FILE" "$home_dir/.ssh/authorized_keys"
ssh-keygen -lf "$home_dir/.ssh/authorized_keys" >/dev/null 2>&1 || fail

if [[ "$ssh_password_auth" == true ]]; then
    ssh_password="$(< "$SSH_PASSWORD_FILE")"
    [[ -n "$ssh_password" && "$ssh_password" != *$'\n'* && "$ssh_password" != *$'\r'* ]] || fail
    ssh_password_size="$(wc -c < "$SSH_PASSWORD_FILE")"
    (( ssh_password_size <= 4096 )) || fail
else
    # Keep the Unix account usable for public-key authentication without a known password.
    ssh_password="$(openssl rand -hex 32)"
fi
printf '%s:%s\n' "$SSH_USER" "$ssh_password" | chpasswd
unset ssh_password

mark_stage ssh-policy
if [[ "$ssh_sudo" == true ]]; then
    usermod -aG sudo "$SSH_USER"
    printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$SSH_USER" > "/etc/sudoers.d/$SSH_USER"
    chmod 0440 "/etc/sudoers.d/$SSH_USER"
    visudo -cf "/etc/sudoers.d/$SSH_USER" >/dev/null
fi

mark_stage ssh-config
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
/usr/sbin/sshd -t || fail

mark_stage launch
sg "$SSH_USER" -c "cd '$home_dir' && exec /opt/go_build_hippopotamus_cmd_admin --admin-password \"\$ADMIN_PASSWORD\" --listen \"\${HIPPO_ADMIN_ADDR:-0.0.0.0:8081}\"" &

exec "$@"
