## Hippopotamus

Middleware, models, and application utilities are in the root.

### Admin user provisioning

Run the application server, then start the standalone admin web service:

```sh
go run ./cmd/admin --server http://localhost:8080 --listen 127.0.0.1:8081
```

Open http://127.0.0.1:8081 to create a user and enroll an authenticator. The page displays a scannable QR code along with the one-time authenticator URI and secret after user creation, then reports completion only when the application accepts the current code.

The application API URL defaults to `HIPPO_URL` or `http://localhost:8080`; the admin listen address defaults to `HIPPO_ADMIN_ADDR` or `127.0.0.1:8081`. The corresponding `--server` and `--listen` flags override those values.

The admin service has no separate login. Keep it bound to loopback unless it is placed behind an authenticated, trusted access boundary. Treat the setup URI and secret as private enrollment material.
