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

tls_cert_input="${HIPPO_TLS_CERT:-}"
tls_key_input="${HIPPO_TLS_KEY:-}"
unset HIPPO_TLS_CERT HIPPO_TLS_KEY
[[ -z "$tls_cert_input" && -z "$tls_key_input" || -n "$tls_cert_input" && -n "$tls_key_input" ]] || fail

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

ssh_use_hippo_shell="${SSH_USE_HIPPO_SHELL:-false}"
case "$ssh_use_hippo_shell" in
    true) ssh_login_shell=/opt/go_build_hippopotamus_cmd_shell ;;
    false) ssh_login_shell=/bin/bash ;;
    *) fail ;;
esac

[[ -r "$SSH_AUTHORIZED_KEYS_FILE" && -s "$SSH_AUTHORIZED_KEYS_FILE" ]] || fail
if [[ "$ssh_password_auth" == true ]]; then
    [[ -r "$SSH_PASSWORD_FILE" && -s "$SSH_PASSWORD_FILE" ]] || fail
fi

mark_stage account
if ! getent passwd "$SSH_USER" >/dev/null; then
    useradd --create-home --user-group --shell "$ssh_login_shell" "$SSH_USER"
else
    usermod --shell "$ssh_login_shell" "$SSH_USER"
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

mark_stage tls-credentials
if [[ -n "$tls_cert_input" || -n "$tls_key_input" ]]; then
    tls_dir=/run/hippopotamus/tls
    tls_cert_file="$tls_dir/tls.crt"
    tls_key_file="$tls_dir/tls.key"
    install -d -m 0700 -o "$ssh_uid" -g "$ssh_gid" "$tls_dir"
    tls_cert_content="${tls_cert_input//\\n/$'\n'}"
    tls_key_content="${tls_key_input//\\n/$'\n'}"
    (umask 077; printf '%s' "$tls_cert_content" > "$tls_cert_file")
    (umask 077; printf '%s' "$tls_key_content" > "$tls_key_file")
    chown "$ssh_uid:$ssh_gid" "$tls_cert_file" "$tls_key_file"
    chmod 0600 "$tls_cert_file" "$tls_key_file"
    cert_public_key="$(openssl x509 -in "$tls_cert_file" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum)" || fail
    key_public_key="$(openssl pkey -in "$tls_key_file" -passin pass: -pubout -outform DER | sha256sum)" || fail
    [[ "$cert_public_key" == "$key_public_key" ]] || fail
    unset cert_public_key key_public_key
    export HIPPO_TLS_CERT_FILE="$tls_cert_file"
    export HIPPO_TLS_KEY_FILE="$tls_key_file"
    unset tls_cert_input tls_key_input tls_cert_content tls_key_content
else
    rm -f /run/hippopotamus/tls/tls.crt /run/hippopotamus/tls/tls.key || fail
fi

mark_stage view-jwt-secret
view_jwt_secret_file="${HIPPO_QUARANTINE_VIEW_JWT_SECRET_FILE:-}"
view_jwt_secret="${HIPPO_QUARANTINE_VIEW_JWT_SECRET:-}"
view_jwt_secret_optional="${HIPPO_QUARANTINE_VIEW_JWT_SECRET_OPTIONAL:-false}"
if [[ ! -v HIPPO_QUARANTINE_VIEW_JWT_SECRET_FILE && ! -v HIPPO_QUARANTINE_VIEW_JWT_SECRET ]]; then
    view_jwt_secret_optional=true
fi
view_jwt_secret_target=/run/hippopotamus/quarantine-view-jwt-signing-key
install -d -m 0700 -o "$ssh_uid" -g "$ssh_gid" /run/hippopotamus
if [[ "$view_jwt_secret_optional" == "true" ]]; then
    view_jwt_secret_file=""
fi
if [[ -n "$view_jwt_secret_file" && -n "$view_jwt_secret" ]]; then
    printf 'entrypoint: configure only one of HIPPO_QUARANTINE_VIEW_JWT_SECRET and HIPPO_QUARANTINE_VIEW_JWT_SECRET_FILE\n' >&2
    fail
fi
view_jwt_secret_configured=false
if [[ -n "$view_jwt_secret_file" ]]; then
    if [[ ! -r "$view_jwt_secret_file" || ! -s "$view_jwt_secret_file" ]]; then
        printf 'entrypoint: configured quarantine-view JWT key file must be readable and contain at least 32 bytes\n' >&2
        fail
    fi
    view_jwt_secret_size="$(wc -c < "$view_jwt_secret_file")"
    if [[ ! "$view_jwt_secret_size" =~ ^[0-9]+$ ]] || (( view_jwt_secret_size < 32 )); then
        printf 'entrypoint: configured quarantine-view JWT key file must contain at least 32 bytes\n' >&2
        fail
    fi
    if [[ "$view_jwt_secret_file" != "$view_jwt_secret_target" ]]; then
        install -m 0400 -o "$ssh_uid" -g "$ssh_gid" "$view_jwt_secret_file" "$view_jwt_secret_target"
    else
        chown "$ssh_uid:$ssh_gid" "$view_jwt_secret_target"
        chmod 0400 "$view_jwt_secret_target"
    fi
    view_jwt_secret_configured=true
elif [[ -n "$view_jwt_secret" ]]; then
    view_jwt_secret_size="$(printf '%s' "$view_jwt_secret" | wc -c)"
    if [[ ! "$view_jwt_secret_size" =~ ^[0-9]+$ ]] || (( view_jwt_secret_size < 32 )); then
        printf 'entrypoint: HIPPO_QUARANTINE_VIEW_JWT_SECRET must contain at least 32 bytes\n' >&2
        fail
    fi
    (umask 077; printf '%s' "$view_jwt_secret" > "$view_jwt_secret_target")
    chown "$ssh_uid:$ssh_gid" "$view_jwt_secret_target"
    chmod 0400 "$view_jwt_secret_target"
    view_jwt_secret_configured=true
elif [[ "$view_jwt_secret_optional" != "true" ]]; then
    printf 'entrypoint: configure a quarantine-view JWT secret or omit the key source for TOTP-only mode\n' >&2
    fail
fi
if [[ "$view_jwt_secret_configured" == "true" ]]; then
    export HIPPO_QUARANTINE_VIEW_JWT_SECRET_FILE="$view_jwt_secret_target"
else
    rm -f "$view_jwt_secret_target" || fail
    unset HIPPO_QUARANTINE_VIEW_JWT_SECRET_FILE
fi
unset HIPPO_QUARANTINE_VIEW_JWT_SECRET HIPPO_QUARANTINE_VIEW_JWT_SECRET_OPTIONAL view_jwt_secret view_jwt_secret_file view_jwt_secret_size view_jwt_secret_optional view_jwt_secret_configured

mark_stage launch
sg "$SSH_USER" -c "cd '$home_dir' && exec /opt/go_build_hippopotamus_cmd_admin --admin-password \"\$ADMIN_PASSWORD\" --listen \"\${HIPPO_ADMIN_ADDR:-0.0.0.0:8081}\"" &

# SVC user needs to read/write /tmp
setfacl -m u:hippo-command:rwX,d:u:hippo-command:rwX /tmp

mkdir -p /tmp/openclaw-sandboxes
chown hippo:hippo /tmp/openclaw-sandboxes
chmod 700 /tmp/openclaw-sandboxes
chmod +t /tmp/openclaw-sandboxes

setfacl -m u:hippo-command:rwx /tmp/openclaw-sandboxes

setfacl -d -m \
    u::rwX,u:hippo-command:rwX,g::---,m::rwX,o::--- \
    /tmp/openclaw-sandboxes

exec "$@"
