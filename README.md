# Hippopotamus

Middleware, models, and application utilities are in the root.

## Start the application and admin CMS

The admin command starts the application API and authenticated CMS in one process:

```sh
go run ./cmd/admin --listen 127.0.0.1:8081 --db ./hippopotamus.db --admin-password 'choose-a-strong-password'
```

`--admin-password` is required and must not be blank. The listener defaults to `127.0.0.1:8081`; `--listen` accepts a host and port. The database defaults to `./hippopotamus.db`, shared by the admin and shell commands. Set `SQLITE_DB_PATH` to choose another default database path; `--db` overrides it. The session CSV output buffer defaults to 32 MiB; use `--session-export-buffer-size` to set a different positive size in bytes.

Open <http://127.0.0.1:8081> and enter the configured admin password. A successful login sets an HttpOnly, SameSite=Strict session cookie with a 12-hour lifetime. Choose **Log out** to revoke the server-side session; an expired session sends the browser back to login. Management APIs require this session and do not fall back to the public application routes.

The admin password is supplied as a command-line argument and is never logged. Keep it out of shared shell history and restrict access to process arguments on the host. The service binds to loopback by default. For a reverse proxy, use HTTPS and configure it to set `X-Forwarded-Proto: https` so the session cookie is marked Secure. For direct TLS termination, configure the optional certificate and key described below.

## Docker SSH deployment

The Docker image builds the shell and admin binaries inside a target-platform build stage, so no prebuilt `build/` artifacts or host Go toolchain are required. Build it with `docker compose build` or `docker compose up --build`. The runtime image installs `ca-certificates` and refreshes the trust bundle during the image build; container startup does not install or refresh certificates. Rebuild and redeploy the image periodically to pick up newer certificate package updates.

The single `compose.yaml` requires the deployment environment to provide `SSH_USER`, `SSH_PASSWORD_SOURCE` (path to the SSH password secret), `SSH_AUTHORIZED_KEYS_SOURCE` (path to the authorized public-key file), and a separate `ADMIN_PASSWORD` for the CMS. `SSH_PASSWORD_AUTH` defaults to `false`; set it to `true` only when password-based SSH login is intended. `SSH_USE_HIPPO_SHELL` defaults to `false`, so SSH login uses `/bin/bash`; set it to `true` to opt into the Hippopotamus shell. Keep secret values out of the Compose file and source control. When the Hippopotamus shell is selected, the **Exec environment** page includes an optional command execution UID. Leave it blank to exec commands directly as the current SSH account (`SSH_USER`); this mode retains that account's normal file and database access. A configured non-root numeric UID is requested with the existing constrained `sudo` rule and `setpriv --no-new-privs`; UID 0 is rejected, while account existence and sudo authorization are not prechecked. The image's current rule only authorizes UID 65532 (`hippo-command`), which has no supplementary groups, is not a sudoer, and cannot traverse the SSH account's home to access SQLite. Other configured UIDs are accepted as settings but will fail at runtime unless the installed sudo policy already permits them. When commands use UID 65532 and the merged child `HOME` points to a separate SSH_USER-owned workspace, the shell adds POSIX ACL access for that UID to existing SSH_USER-owned workspace files and directories, plus default ACLs for newly created entries (subject to each entry's creation mode). Existing top-level `.bashrc` receives read/write access without execute permission; other files retain execute access only when they were already executable. The shell grants execute-only traversal on caller-owned ancestors as needed; it does not follow symlinks, change ownership, or modify the ordinary passwd home. If the SQLite database resolves inside the workspace, execution is refused rather than exposing it. POSIX ACL masks are adjusted while preserving existing group-class effective permissions. The runtime image installs `acl` for this behavior. The merged command environment and argument vector are passed without shell interpolation. The admin launcher in `entrypoint.sh` remains unchanged: `sg` changes its group context, not its UID; in this image the admin process retains the container's root UID.

The image does not configure container-network sysctls or a seccomp profile. To prevent the sandbox UID from binding privileged ports 1–65534, the deployment runtime must set `net.ipv4.ip_unprivileged_port_start=65535` in the container's network namespace; `65536` is invalid on Linux. With that valid maximum alone, port 65535 remains unprivileged and bindable, and without the runtime setting only ports below the default threshold are denied. Keep `CAP_NET_BIND_SERVICE` available to the root admin process so its listener can bind under the raised threshold. Denying `bind(2)` on every port (including 65535) requires a runtime seccomp policy or another stronger sandbox mechanism; this simple UID transition does not provide that guarantee. The admin password is passed to the existing admin CLI flag, so restrict access to the container environment and process arguments. HTTPS is optional and disabled by default. To enable HTTPS on both the admin listener and the temporary quarantined-session listener, provide `HIPPO_TLS_CERT` and `HIPPO_TLS_KEY` as PEM text; escaped `\\n` sequences are expanded to line breaks. For example, keep the values in a protected deployment environment or an untracked `.env` file, then run `docker compose up --build`. Compose passes the text only to the entrypoint, which writes the pair under `/run/hippopotamus/tls` with mode `0600` for the SSH account and unsets the text variables before starting services. Do not commit certificate or private-key values. Both values are required, and malformed or mismatched pairs fail TLS startup. Without either value the services remain HTTP. For processes launched outside the image, set `HIPPO_TLS_CERT_FILE` and `HIPPO_TLS_KEY_FILE` to readable PEM files; they must be supplied together. No default or snake-oil certificate is generated.

For file-based TLS configuration, `/etc/hippo/hippo.conf` accepts these path-only entries (blank lines and lines starting with `#` are ignored):

```conf
tls_cert_file=/etc/hippo/tls/server.crt
tls_key_file=/etc/hippo/tls/server.key
```

The private key stays in its separate protected file; never put PEM contents in `hippo.conf`. The supported settings are exactly `tls_cert_file` and `tls_key_file`; malformed lines, duplicate or unknown settings, and an incomplete pair fail startup with an error. A complete `HIPPO_TLS_CERT_FILE`/`HIPPO_TLS_KEY_FILE` environment pair takes precedence over the config-file pair; if either environment variable is set, both must be set. If neither source configures TLS, the existing `/run/hippopotamus/tls/tls.crt` and `/run/hippopotamus/tls/tls.key` defaults are used when both files exist, HTTPS stays disabled when neither exists, and a partial default pair fails startup. The selected certificate and key are loaded and checked before the service starts.

Compose uses an explicit bridge network with published-port forwarding rather than host networking. SSH is published on host port 2222, the authenticated admin UI is restricted to host loopback port 8081, and the quarantiner release flow gets the application’s default port range (49152–65535) mapped to the same container ports. The admin and shell commands use the shared default database path from the account’s home directory; the admin runs as the image’s inherited user (root in this image) and switches only to the SSH account’s group, so this does not provide admin process isolation. `SSH_SUDO` defaults to `false`; enabling it grants passwordless sudo access to all commands in the container and should be limited to trusted deployments.

The container PR workflow builds both `linux/amd64` and `linux/arm64` images without publishing them. A separate workflow publishes only pushes to `main` to GHCR at `ghcr.io/alexander-wei/hippopotamus`, using the repository-provided `GITHUB_TOKEN` with package-write permission. Each publish tags the image and source commit with `vMAJOR.MINOR.PATCH`, the commit SHA, and `latest`. The version defaults to a patch bump from the latest SemVer tag (starting at `v0.0.1`); add `[minor]` or `[major]` to any unreleased commit message to request that bump, with `[major]` taking precedence. PR builds never authenticate to GHCR or publish. The release job alone has `contents: write` to create the Git version tag.

## CMS workflows

The dashboard navigation provides the following workflows:

- **Users & TOTP:** create a user, search and inspect users, edit tags, reset or revoke an authenticator, and delete users. Creating a user starts enrollment. The QR code, authenticator URI, and secret are presented only in that one-time enrollment/reset flow. Scan or enter the setup material, submit the current authenticator code to verify enrollment, and close the setup dialog to clear the displayed setup material. A reset immediately invalidates the previous authenticator.
- **Match rules:** create, inspect, edit, and delete regular-expression match rules. The server validates patterns before saving. Use **Edit tags** to manage the rule's shared key/value tags.
- **Exec environment:** configure merged environment variables and an optional command execution UID. Blank runs commands directly as the SSH account; a non-root UID is attempted through the existing sudo policy, so unsupported targets fail when executed.
- **Sessions:** browse paginated session records, inspect command details, filter by UUID or tags, edit tags, and explicitly confirm a quarantine-release action. Sessions are operational records; the CMS does not create them.
- **Quarantines:** browse paginated quarantine records and their session/match details, filter by session UUID or tags, edit tags, and release the associated session after confirmation.
- **Webhook:** add, edit, and delete quarantine notification destinations, including endpoint URLs, configurable request headers, and editable message templates with a rendered JSON preview. Remove every destination to disable webhook notifications.

Tag editors accept key/value pairs, reject blank or duplicate keys, and allow clearing all tags. API and validation errors appear in the dashboard. Deleting users or rules, resetting/revoking TOTP, and releasing a session require an explicit confirmation.

The authenticated `/secure/api/quarantine-webhooks` collection manages zero or more quarantine notification destinations. `GET` returns a list; `POST` adds a destination with JSON such as `{"endpoint_url":"https://example.com/hook","headers":{"Authorization":"Bearer …","X-Source":"hippopotamus"}}`. Use `PUT /secure/api/quarantine-webhooks/:id` to edit an item and `DELETE /secure/api/quarantine-webhooks/:id` to remove it. An empty list disables notifications. URLs must be absolute HTTP(S) URLs without credentials or fragments; header names and values are validated. Header values are only available on authenticated responses and are never written to application logs.

When a session is quarantined, each configured endpoint receives the `session.quarantined` event. See [the webhook payload, example, and JSON Schema](docs/quarantine-webhook.md).

Webhook TLS certificate verification is disabled by default so endpoints with certificates signed by an unknown authority can receive notifications. Set `HIPPO_WEBHOOK_SKIP_TLS_VERIFY=false` to require normal certificate and hostname verification. Disabling verification makes webhook connections vulnerable to interception; only use it with trusted endpoints and networks.

The admin service initializes and migrates the SQLite database on startup without deleting existing user or TOTP enrollment data. A separately started shell/API server is not required to use the CMS. Application routes that remain public are separate from the admin-only management routes.

## Quarantiner listener

The quarantiner listener tries the first available port in the inclusive range configured by `HIPPO_QUARANTINE_PORT_START` and `HIPPO_QUARANTINE_PORT_END`. Defaults are `49152` and `65535`; set both to limit the range. Invalid ranges and exhausted ranges are reported as startup errors.
