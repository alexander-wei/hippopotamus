# Quarantine webhook event

When a command is quarantined, Hippopotamus sends an HTTP `POST` to each configured webhook endpoint's full URL. No requests are made when the webhook list is empty. Configured headers are included, and `Content-Type` is set to `application/json`. Delivery runs separately from quarantine. Each configured destination is attempted independently and gets one structured outcome log with its configuration ID, HTTP status or failure category, and elapsed time. Logs do not include endpoint URLs, request headers, credentials, or webhook body contents. The outbound HTTP client times out after 35 seconds. Configure the receiver Lambda timeout to 30 seconds so provider latency and cold starts have room to complete; the extra five seconds lets Hippopotamus observe the Lambda response rather than giving up first.

TLS certificate verification is disabled by default, allowing certificates signed by an unknown authority. Set `HIPPO_WEBHOOK_SKIP_TLS_VERIFY=false` to enable normal certificate-chain and hostname verification. Disabling verification allows an attacker on the connection path to impersonate the webhook server, so use strict verification when the endpoint certificate is trusted.

The request body follows [the JSON Schema](quarantine-webhook.schema.json):

```json
{
  "event": "session.quarantined",
  "occurred_at": "2026-12-09T15:04:05Z",
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "msg": "Session 550e8400-e29b-41d4-a716-446655440000 was quarantined.",
  "server_details": "",
  "server_address": "",
  "ip_address": "",
  "user_ip_address": ""
}
```

`occurred_at` is the UTC event time in RFC 3339 format. `session_id` is the session UUID. The event name and field names are stable. The server and IP properties are empty strings when their values are unavailable. Each webhook destination has its own `message_template`, which is rendered into the `msg` string before JSON encoding.

## Message template

Templates use Go's `text/template` syntax, for example:

```text
Session {{.Session}} was quarantined. Release: {{.ReleaseURL}}
Command: {{printf "%.30s" .Cmd}}
```

Use the standard `printf` precision form to truncate a string (the example limits the displayed command to 30 Unicode code points (runes), not bytes); there is no custom template truncation syntax.

The supported values are:

| Value | Meaning |
| --- | --- |
| `{{.ReleaseURL}}` | Relative release-flow path for the session, such as `/sessions/<uuid>/release`. |
| `{{.ReleasePort}}` | Numeric port selected by the quarantined application's release listener for that session. It is the successfully bound port, not the configured range's start or the admin listener port. |
| `{{.Session}}` | The session UUID. |
| `{{.Cmd}}` | The quarantined executable followed by its arguments, joined with spaces in the same display format as the authenticated release page. It is a display string, not a shell-escaped command for replay. |
| `{{.ServerDetails}}` | Server details, when available. |
| `{{.ServerAddress}}` | Server address, when available. |
| `{{.IPAddress}}` | IP address, when available. |
| `{{.UserIPAddress}}` | User IP address, when available. |

Unavailable values, including the server and IP values not present in the quarantine event context, render as empty strings. Unknown map keys also render as empty strings. The authenticated admin editor preview uses the most recent quarantined session's same combined command string for `{{.Cmd}}` when one is recorded; otherwise it marks `{{.Cmd}}` unavailable and renders it empty. The preview has no quarantined application's release listener, so `{{.ReleasePort}}` is marked unavailable there and rendered empty; the preview's `{{.IPAddress}}` uses the admin app listener IP (not the browser client's IP) and is explicitly identified as admin-app context. Neither preview value is substituted for the actual release listener port in a delivered webhook. A missing `message_template` on an existing configuration is treated as an empty template, so it produces `"msg": ""`; an empty template explicitly saved has the same result. Template values are rendered as text and then encoded by Go's JSON encoder, so quotes, backslashes, and newlines in the rendered message are escaped safely in the JSON request.

The authenticated `/secure/api/quarantine-webhooks` API accepts and returns `message_template` alongside each destination's endpoint and headers. Include it when creating or updating a configuration. For compatibility with existing API clients, omitting it on `PUT` preserves the destination's saved template; omitting it on `POST` creates an empty template. Templates with invalid Go template syntax are rejected when saved.
