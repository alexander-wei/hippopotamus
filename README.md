# Hippopotamus

Middleware, models, and application utilities are in the root.

## Start the application and admin CMS

The admin command starts the application API and authenticated CMS in one process:

```sh
go run ./cmd/admin --listen 127.0.0.1:8081 --db ./hippopotamus.db --admin-password-file /path/to/admin-password
```

Supply exactly one of `--admin-password` and `--admin-password-file`; either is required and must not be blank. Prefer the file option so the password is not exposed in process arguments. The listener defaults to `127.0.0.1:8081`; `--listen` accepts a host and port. The database defaults to `./hippopotamus.db`, shared by the admin and shell commands. Set `SQLITE_DB_PATH` to choose another default database path; `--db` overrides it.

Open <http://127.0.0.1:8081> and enter the configured admin password. A successful login sets an HttpOnly, SameSite=Strict session cookie with a 12-hour lifetime. Choose **Log out** to revoke the server-side session; an expired session sends the browser back to login. Management APIs require this session and do not fall back to the public application routes.

The password-file contents are never logged. Protect the source file and restrict access to it. The legacy `--admin-password` option can expose its value in process arguments, so use `--admin-password-file` outside local development. The service binds to loopback by default. If exposing it through a reverse proxy, use HTTPS so the session cookie is marked Secure, and configure the proxy to set `X-Forwarded-Proto: https`.

## Docker SSH deployment

The shell image expects the two compiled commands under `build/`:

```sh
mkdir -p build
go build -o build/go_build_hippopotamus_cmd_shell ./cmd/shell
go build -o build/go_build_hippopotamus_cmd_admin ./cmd/admin
```

The account name is provided through `.env`; the image does not bake in an SSH username or password. Create the public-key and admin-password files, keep them out of version control, then start the default key-only service:

```sh
cp .env.example .env
mkdir -p secrets
chmod 700 secrets
# Put one or more authorized public keys in secrets/authorized_keys.
openssl rand -base64 32 > secrets/admin_password
chmod 600 secrets/admin_password
# Edit .env if the account name or secret file paths should differ.
docker compose up --build
```

The default SSH configuration requires an authorized public key, disables SSH password and keyboard-interactive authentication, and denies root login. The admin service reads its password from a runtime-mounted secret file. `SSH_SUDO` defaults to `false`; only set it to `true` for a trusted deployment because that grants the SSH account passwordless sudo access to all commands in the container.

To explicitly enable SSH password authentication, create `secrets/ssh_password`, set `SSH_PASSWORD_SOURCE=./secrets/ssh_password` in `.env`, and opt into the separate override:

```sh
openssl rand -base64 32 > secrets/ssh_password
chmod 600 secrets/ssh_password
docker compose -f compose.yaml -f compose.password-auth.yaml up --build
```

Password authentication remains disabled unless this override is used. Do not put password values in `.env`, Docker build arguments, or checked-in files. `compose.yaml` uses host networking, so its `ports` entries do not remap ports: SSH listens on host TCP 22, while the admin service defaults to host loopback `127.0.0.1:8081`. The quarantiner listener also binds on the host using its configured port range.

## CMS workflows

The dashboard navigation provides the following workflows:

- **Users & TOTP:** create a user, search and inspect users, edit tags, reset or revoke an authenticator, and delete users. Creating a user starts enrollment. The QR code, authenticator URI, and secret are presented only in that one-time enrollment/reset flow. Scan or enter the setup material, submit the current authenticator code to verify enrollment, and close the setup dialog to clear the displayed setup material. A reset immediately invalidates the previous authenticator.
- **Match rules:** create, inspect, edit, and delete regular-expression match rules. The server validates patterns before saving. Use **Edit tags** to manage the rule's shared key/value tags.
- **Sessions:** browse paginated session records, inspect command details, filter by UUID or tags, edit tags, and explicitly confirm a quarantine-release action. Sessions are operational records; the CMS does not create them.
- **Quarantines:** browse paginated quarantine records and their session/match details, filter by session UUID or tags, edit tags, and release the associated session after confirmation.
- **Webhook:** add, edit, and delete quarantine notification destinations, including each endpoint URL and its configurable request headers. Remove every destination to disable webhook notifications.

Tag editors accept key/value pairs, reject blank or duplicate keys, and allow clearing all tags. API and validation errors appear in the dashboard. Deleting users or rules, resetting/revoking TOTP, and releasing a session require an explicit confirmation.

The authenticated `/secure/api/quarantine-webhooks` collection manages zero or more quarantine notification destinations. `GET` returns a list; `POST` adds a destination with JSON such as `{"endpoint_url":"https://example.com/hook","headers":{"Authorization":"Bearer …","X-Source":"hippopotamus"}}`. Use `PUT /secure/api/quarantine-webhooks/:id` to edit an item and `DELETE /secure/api/quarantine-webhooks/:id` to remove it. An empty list disables notifications. URLs must be absolute HTTP(S) URLs without credentials or fragments; header names and values are validated. Header values are only available on authenticated responses and are never written to application logs.

When a session is quarantined, each configured endpoint receives the `session.quarantined` event. See [the webhook payload, example, and JSON Schema](docs/quarantine-webhook.md).

The admin service initializes and migrates the SQLite database on startup without deleting existing user or TOTP enrollment data. A separately started shell/API server is not required to use the CMS. Application routes that remain public are separate from the admin-only management routes.

## Quarantiner listener

The quarantiner listener tries the first available port in the inclusive range configured by `HIPPO_QUARANTINE_PORT_START` and `HIPPO_QUARANTINE_PORT_END`. Defaults are `49152` and `65535`; set both to limit the range. Invalid ranges and exhausted ranges are reported as startup errors.
