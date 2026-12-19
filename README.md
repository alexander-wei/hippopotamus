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

The single `compose.yaml` requires the deployment environment to provide `SSH_USER`, `SSH_PASSWORD_SOURCE` (path to the SSH password secret), `SSH_AUTHORIZED_KEYS_SOURCE` (path to the authorized public-key file), and a separate `ADMIN_PASSWORD` for the CMS. `SSH_PASSWORD_AUTH` defaults to `false`; set it to `true` only when password-based SSH login is intended. SSH connections always use the Hippopotamus shell; `SSH_USE_HIPPO_SHELL` defaults to `true`, and explicitly setting it to `false` fails startup rather than bypassing command isolation. Keep secret values out of the Compose file and source control. The admin password is passed to the existing admin CLI flag, so restrict access to the container environment and process arguments. HTTPS is optional and disabled by default. To enable HTTPS on both the admin listener and the temporary quarantined-session listener, provide `HIPPO_TLS_CERT` and `HIPPO_TLS_KEY` as PEM text; escaped `\\n` sequences are expanded to line breaks. For example, keep the values in a protected deployment environment or an untracked `.env` file, then run `docker compose up --build`. Compose passes the text only to the entrypoint, which writes the pair under `/run/hippopotamus/tls` with mode `0600` for the SSH account and unsets the text variables before starting services. Do not commit certificate or private-key values. Both values are required, and malformed or mismatched pairs fail TLS startup. Without either value the services remain HTTP. For processes launched outside the image, set `HIPPO_TLS_CERT_FILE` and `HIPPO_TLS_KEY_FILE` to readable PEM files; they must be supplied together. No default or snake-oil certificate is generated.

For file-based TLS configuration, `/etc/hippo/hippo.conf` accepts these path-only entries (blank lines and lines starting with `#` are ignored):

```conf
tls_cert_file=/etc/hippo/tls/server.crt
tls_key_file=/etc/hippo/tls/server.key
```

The private key stays in its separate protected file; never put PEM contents in `hippo.conf`. The supported settings are exactly `tls_cert_file` and `tls_key_file`; malformed lines, duplicate or unknown settings, and an incomplete pair fail startup with an error. A complete `HIPPO_TLS_CERT_FILE`/`HIPPO_TLS_KEY_FILE` environment pair takes precedence over the config-file pair; if either environment variable is set, both must be set. If neither source configures TLS, the existing `/run/hippopotamus/tls/tls.crt` and `/run/hippopotamus/tls/tls.key` defaults are used when both files exist, HTTPS stays disabled when neither exists, and a partial default pair fails startup. The selected certificate and key are loaded and checked before the service starts.

Compose uses an explicit bridge network with published-port forwarding rather than host networking. SSH is published on host port 2222, the authenticated admin UI is restricted to host loopback port 8081, and the quarantiner release flow gets the application’s default port range (49152–65535) mapped to the same container ports. The container admin service remains root and uses `NET_BIND_SERVICE` so it can bind its listener below the configured unprivileged-port threshold. The Compose runtime sets the network-namespace sysctl `net.ipv4.ip_unprivileged_port_start` to `65535`; Linux accepts values only through the maximum port number `65535`, so `65536` is invalid and port 65535 remains unprivileged under that sysctl alone. Each Hippopotamus-launched command runs under the dedicated non-login `hippo-command` account, with no supplementary groups; its `sandbox-workspace` primary group is shared with the SSH controller only for the home-directory workspace. A seccomp filter denies `bind(2)` and `io_uring_setup` before the command is exec’d. This blocks binding TCP, UDP, and local sockets for sandboxed commands, including the otherwise-unprivileged port 65535. `NET_BIND_SERVICE` must remain available to the root admin service; the sandbox account does not inherit it and cannot use sudo to become root. The command account cannot traverse the SQLite parent directory. The DB defaults to `/var/lib/hippopotamus/hippopotamus.db`, owned by root and the dedicated `hippopotamus-db` group; only the SSH controller account is added to that group. On first startup, the old default DB and SQLite sidecars are moved from the SSH home into the protected path; startup fails rather than overwriting if both locations already contain a DB. A custom `SQLITE_DB_PATH` must be absolute, contain no whitespace, and use a dedicated DB parent directory outside the SSH home and protected system directories; the entrypoint makes that directory root-owned, setgid, and accessible only to root and `hippopotamus-db`. On migration, the entrypoint creates the protected parent first, checks for collisions at the DB and sidecar paths, then moves the legacy DB and sidecars and assigns them the protected ownership and mode. `SSH_SUDO` no longer grants general or root sudo: the only sudoers entry allows the shell to invoke the sandbox helper as `hippo-command`; the shell passes the merged environment through an anonymous file descriptor rather than helper arguments. `SSH_SUDO=true` is deprecated and only emits a warning. The sudoers `closefrom_override` setting applies only to the SSH account and is needed to pass the anonymous environment file descriptor to the helper; it does not authorize any other command. The per-process seccomp restriction is enforced by the helper and does not depend on a build-time sysctl; external runtimes should set the namespace sysctl to the valid maximum `65535` and retain `NET_BIND_SERVICE` for the admin if it must bind below that threshold.

The container PR workflow builds both `linux/amd64` and `linux/arm64` images without publishing them. A separate workflow publishes only pushes to `main` to GHCR at `ghcr.io/alexander-wei/hippopotamus`, using the repository-provided `GITHUB_TOKEN` with package-write permission. Each publish tags the image and source commit with `vMAJOR.MINOR.PATCH`, the commit SHA, and `latest`. The version defaults to a patch bump from the latest SemVer tag (starting at `v0.0.1`); add `[minor]` or `[major]` to any unreleased commit message to request that bump, with `[major]` taking precedence. PR builds never authenticate to GHCR or publish. The release job alone has `contents: write` to create the Git version tag.

## CMS workflows

The dashboard navigation provides the following workflows:

- **Users & TOTP:** create a user, search and inspect users, edit tags, reset or revoke an authenticator, and delete users. Creating a user starts enrollment. The QR code, authenticator URI, and secret are presented only in that one-time enrollment/reset flow. Scan or enter the setup material, submit the current authenticator code to verify enrollment, and close the setup dialog to clear the displayed setup material. A reset immediately invalidates the previous authenticator.
- **Match rules:** create, inspect, edit, and delete regular-expression match rules. The server validates patterns before saving. Use **Edit tags** to manage the rule's shared key/value tags.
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
