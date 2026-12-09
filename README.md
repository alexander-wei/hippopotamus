## Hippopotamus

Middleware, models, and application utilities are in the root.

### Start the application and admin UI

Run the admin command to start the complete application API and user-provisioning UI in one process:

```sh
go run ./cmd/admin --listen 127.0.0.1:8081 --db ./hippopotamus.db --admin-password 'choose-a-strong-password'
```

Open http://127.0.0.1:8081 and log in with the required `--admin-password` value to create a user and enroll an authenticator. Successful login sets an HttpOnly, SameSite session cookie that expires after 12 hours; use the admin logout action to revoke it. The page displays a scannable QR code along with the one-time authenticator URI and secret after user creation, then reports completion only when the application accepts the current code. Admin enrollment and management routes are available only in this admin service; public application routes remain available without an admin login. A separately started shell/API server is not required.

The SQLite database path defaults to `./hippopotamus.db`, shared by the admin and shell commands. Set `SQLITE_DB_PATH` to use another path; the admin command's `--db` flag overrides it. The application database is initialized and migrated on startup without deleting existing user or TOTP enrollment data.

The admin password is provided as a command-line argument and is never logged. Keep it out of shared shell history and restrict access to process arguments on the host. The admin service defaults to loopback; use HTTPS in production so the session cookie is marked Secure. Treat the setup URI and secret as private enrollment material.

The quarantiner listener tries the first available port in the inclusive range configured by `HIPPO_QUARANTINE_PORT_START` and `HIPPO_QUARANTINE_PORT_END`. The defaults are `49152` and `65535`; set both to limit the range. Invalid ranges and exhausted ranges are reported as startup errors.
