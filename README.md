## Hippopotamus

Middleware, models, and application utilities are in the root.

### Admin user provisioning

With the application server running, provision a user and enroll an authenticator with:

```sh
go run ./cmd/admin --server http://localhost:8080 --name alice
```

`--server` defaults to `HIPPO_URL` or `http://localhost:8080`. The command displays the one-time authenticator URI and secret, then prompts for a current code; it reports completion only after the server accepts the code.