# Quarantine webhook event

When a command is quarantined and a webhook endpoint is configured, Hippopotamus sends an HTTP `POST` to the endpoint's full URL. Configured headers are included, and `Content-Type` is set to `application/json`. Delivery runs separately from quarantine and has a five-second request timeout; failed deliveries are logged without logging configured header values. No request is made when the endpoint is not configured.

The request body follows [the JSON Schema](quarantine-webhook.schema.json):

```json
{
  "event": "session.quarantined",
  "occurred_at": "2026-12-09T15:04:05Z",
  "session_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

`occurred_at` is the UTC event time in RFC 3339 format. `session_id` is the session UUID. The event name and field names are stable; the object contains no additional fields.
