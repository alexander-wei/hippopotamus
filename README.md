## Hippopotamus

Middleware, models, and application utilities are in the root.

### Start the application and admin UI

Run the admin command to start the complete application API and user-provisioning UI in one process:

```sh
go run ./cmd/admin --listen 127.0.0.1:8081 --db ./hippopotamus.db
```

Open http://127.0.0.1:8081 to create a user and enroll an authenticator. The page displays a scannable QR code along with the one-time authenticator URI and secret after user creation, then reports completion only when the application accepts the current code. The same server exposes the application API routes, including quarantine, users, and TOTP endpoints; a separately started shell/API server is not required.

The SQLite database path defaults to `./hippopotamus.db`, shared by the admin and shell commands. Set `SQLITE_DB_PATH` to use another path; the admin command's `--db` flag overrides it. The application database is initialized and migrated on startup without deleting existing user or TOTP enrollment data.

The admin UI has no separate login. Keep it bound to loopback unless it is placed behind an authenticated, trusted access boundary. Treat the setup URI and secret as private enrollment material.

The quarantiner listener tries the first available port in the inclusive range configured by `HIPPO_QUARANTINE_PORT_START` and `HIPPO_QUARANTINE_PORT_END`. The defaults are `8080` and `65535`; set both to limit the range, for example `8080` and `8090`. Invalid ranges and exhausted ranges are reported as startup errors.
