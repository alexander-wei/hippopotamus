#!/usr/bin/env bash
set -Eeuo pipefail

stage=initialize
sandbox_user=hippo-command
sandbox_group=sandbox-workspace
db_group=hippopotamus-db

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
[[ "$SSH_USER" =~ ^[a-z_][a-z0-9_-]{0,30}$ && "$SSH_USER" != root && "$SSH_USER" != all && "$SSH_USER" != "$sandbox_user" ]] || fail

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

ssh_use_hippo_shell="${SSH_USE_HIPPO_SHELL:-true}"
case "$ssh_use_hippo_shell" in
    true) ssh_login_shell=/opt/go_build_hippopotamus_cmd_shell ;;
    # A normal login shell would bypass command isolation and is no longer
    # supported; fail closed rather than silently run commands unsandboxed.
    false) fail ;;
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
[[ "$ssh_uid" =~ ^[0-9]+$ && "$ssh_uid" -ne 0 && "$ssh_gid" =~ ^[0-9]+$ && "$ssh_gid" -ne 0 ]] || fail
home_dir="$(getent passwd "$SSH_USER" | cut -d: -f6)"
[[ "$home_dir" == /* && "$home_dir" != / && ! -L "$home_dir" ]] || fail

mark_stage sandbox-account
if ! getent group "$db_group" >/dev/null; then
    groupadd --system "$db_group"
fi
if ! getent group "$sandbox_group" >/dev/null; then
    groupadd --system "$sandbox_group"
fi
if ! getent passwd "$sandbox_user" >/dev/null; then
    useradd --system --no-user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --gid "$sandbox_group" "$sandbox_user"
else
    usermod --groups "" --home /nonexistent --shell /usr/sbin/nologin --gid "$sandbox_group" "$sandbox_user"
fi
usermod --lock "$sandbox_user"
sandbox_uid="$(id -u "$sandbox_user")"
sandbox_gid="$(id -g "$sandbox_user")"
[[ "$sandbox_uid" =~ ^[0-9]+$ && "$sandbox_uid" -ne 0 && "$sandbox_uid" -ne "$ssh_uid" ]] || fail
[[ "$sandbox_gid" =~ ^[0-9]+$ && "$sandbox_gid" -ne 0 ]] || fail
[[ "$(id -gn "$sandbox_user")" == "$sandbox_group" && "$(id -G "$sandbox_user")" == "$sandbox_gid" ]] || fail
usermod --append --groups "$db_group,$sandbox_group" "$SSH_USER"
db_gid="$(getent group "$db_group" | cut -d: -f3)"
[[ "$db_gid" =~ ^[0-9]+$ && "$db_gid" -ne 0 && "$db_gid" -ne "$sandbox_gid" ]] || fail

mark_stage home
if [[ ! -d "$home_dir" ]]; then
    install -d -m 2770 -o "$ssh_uid" -g "$sandbox_gid" "$home_dir"
fi
chown "$ssh_uid:$sandbox_gid" "$home_dir"
chmod 2770 "$home_dir"

# The shell controller retains database access through a dedicated group, but
# sandbox commands cannot traverse the DB directory. Keep the DB outside the
# SSH home so a writable command workspace never implies DB access.
db_path_input="${SQLITE_DB_PATH:-/var/lib/hippopotamus/hippopotamus.db}"
[[ "$db_path_input" == /* && "$db_path_input" != *[[:space:]]* ]] || fail
[[ ! -L "$db_path_input" ]] || fail
db_path="$(realpath -m -- "$db_path_input")"
[[ "$db_path" =~ ^/[A-Za-z0-9_./-]+$ ]] || fail
db_dir="$(dirname -- "$db_path")"
case "$db_dir" in
    /|/bin|/bin/*|/boot|/boot/*|/dev|/dev/*|/etc|/etc/*|/home|/home/*|/lib|/lib/*|/lib32|/lib32/*|/lib64|/lib64/*|/libx32|/libx32/*|/media|/media/*|/mnt|/mnt/*|/opt|/opt/*|/proc|/proc/*|/root|/root/*|/run|/run/*|/sbin|/sbin/*|/srv|/sys|/sys/*|/tmp|/tmp/*|/usr|/usr/*|/var|/var/cache|/var/cache/*|/var/lib|/var/log|/var/log/*|/var/tmp|/var/tmp/*|"$home_dir"|"$home_dir"/*) fail ;;
esac
[[ ! -d "$db_path" ]] || fail
install -d -m 2770 -o root -g "$db_gid" "$db_dir"
chown root:"$db_gid" "$db_dir"
chmod 2770 "$db_dir"

# Move the legacy database only when every destination is absent; do not
# overwrite an orphaned SQLite sidecar on a restart or partial migration.
if [[ -z "${SQLITE_DB_PATH:-}" || "$db_path" == /var/lib/hippopotamus/hippopotamus.db ]]; then
    legacy_db="$home_dir/hippopotamus.db"
    if [[ -e "$legacy_db" ]]; then
        [[ ! -L "$legacy_db" && ! -e "$db_path" && ! -L "$db_path" ]] || fail
        for suffix in "" -wal -shm -journal; do
            legacy_file="$legacy_db$suffix"
            if [[ -e "$legacy_file" ]]; then
                [[ ! -L "$legacy_file" && ! -e "$db_path$suffix" && ! -L "$db_path$suffix" ]] || fail
            fi
        done
        for suffix in "" -wal -shm -journal; do
            legacy_file="$legacy_db$suffix"
            if [[ -e "$legacy_file" ]]; then
                mv -- "$legacy_file" "$db_path$suffix"
            fi
        done
    fi
fi
for suffix in "" -wal -shm -journal; do
    [[ ! -L "$db_path$suffix" ]] || fail
done
touch -- "$db_path"
for suffix in "" -wal -shm -journal; do
    if [[ -e "$db_path$suffix" ]]; then
        chown root:"$db_gid" "$db_path$suffix"
        chmod 0660 "$db_path$suffix"
    fi
done
export SQLITE_DB_PATH="$db_path"
runuser -u "$SSH_USER" -- test -w "$db_path" || fail
if runuser -u "$sandbox_user" -- test -x "$db_dir"; then
    fail
fi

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
# Remove any legacy broad-sudo grants from a prior container startup. The
# shell needs only the one passwordless transition to the sandbox helper.
gpasswd -d "$SSH_USER" sudo >/dev/null 2>&1 || true
if id -Gn "$SSH_USER" | tr ' ' '\n' | grep -Fxq sudo; then
    fail
fi
rm -f -- "/etc/sudoers.d/$SSH_USER"
sudoers_file=/etc/sudoers.d/hippopotamus-command
printf 'Defaults:%s closefrom_override\n%s ALL=(%s) NOPASSWD: /opt/go_build_hippopotamus_cmd_sandbox\n' "$SSH_USER" "$SSH_USER" "$sandbox_user" > "$sudoers_file"
chmod 0440 "$sudoers_file"
visudo -cf "$sudoers_file" >/dev/null
if [[ "$ssh_sudo" == true ]]; then
    printf 'entrypoint: SSH_SUDO=true is deprecated; only the sandbox helper is allowed, never root or arbitrary sudo.\n' >&2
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
SetEnv SQLITE_DB_PATH=$db_path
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

mark_stage launch
umask 0007

# The admin service runs as the configured SSH_USER (commonly "hippo"), not
# UID 0. Keep only the DB/workspace supplementary groups and NET_BIND_SERVICE
# needed to bind below ip_unprivileged_port_start. Compose must retain this
# capability in the container bounding set; sandbox commands never receive it.
admin_supplementary_groups=()
if [[ "$db_gid" != "$ssh_gid" ]]; then
    admin_supplementary_groups+=("$db_gid")
fi
if [[ "$sandbox_gid" != "$ssh_gid" ]]; then
    admin_supplementary_groups+=("$sandbox_gid")
fi
((${#admin_supplementary_groups[@]} > 0)) || fail
admin_groups="$(IFS=,; printf '%s' "${admin_supplementary_groups[*]}")"
setpriv --list-caps | grep -Fxq net_bind_service || fail
admin_drop_caps="$(setpriv --list-caps | awk '$0 != "net_bind_service" { if (seen++) printf ","; printf "-%s", $0 }')"
[[ -n "$admin_drop_caps" ]] || fail

setpriv --reuid "$ssh_uid" --regid "$ssh_gid" --groups "$admin_groups" \
    --bounding-set="$admin_drop_caps" --inh-caps=-all,+net_bind_service \
    --ambient-caps=-all,+net_bind_service -- \
    /opt/go_build_hippopotamus_cmd_admin --admin-password "$ADMIN_PASSWORD" \
    --listen "${HIPPO_ADMIN_ADDR:-0.0.0.0:8081}" &

exec "$@"
