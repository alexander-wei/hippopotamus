package quarantine

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func (this *Controller) ReleaseSessionFlow(c *gin.Context) {
	var uri struct {
		UUID string `uri:"uuid" binding:"required,uuid"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		c.String(http.StatusBadRequest, "Invalid session UUID.")
		return
	}

	c.Header("Cache-Control", "no-store")
	c.Header("Content-Security-Policy", "default-src 'none'; style-src https://cdn.jsdelivr.net; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(releaseSessionPage))
}

const releaseSessionPage = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>Release quarantined session · Hippopotamus</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <script>
    document.addEventListener("DOMContentLoaded", () => {
      const form = document.getElementById("release-form");
      const codeInput = document.getElementById("code");
      const commandInput = document.getElementById("command");
      const commandStatus = document.getElementById("command-status");
      const message = document.getElementById("message");
      const button = form.querySelector("button");

      async function loadCommand() {
        try {
          const sessionPath = window.location.pathname.slice(0, -"/release".length);
          const response = await fetch(sessionPath, {cache: "no-store", credentials: "same-origin"});
          if (!response.ok) throw new Error("Could not load the session command.");
          const session = await response.json();
          const command = session.Command0 ?? session.command0 ?? "";
          const args = session.CommandArgs ?? session.commandargs ?? [];
          commandInput.value = [command, ...(Array.isArray(args) ? args : [])].join(" ");
          commandStatus.textContent = commandInput.value ? "Recorded command loaded." : "No command is recorded for this session.";
        } catch (_) {
          commandStatus.textContent = "Could not load the command for this session.";
        }
      }
      loadCommand();

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        message.className = "alert d-none";
        message.textContent = "";
        button.disabled = true;

        try {
          const endpoint = window.location.pathname.slice(0, -"/release".length) + "/allow";
          const response = await fetch(endpoint, {
            method: "GET",
            headers: {"X-TOTP-Passcode": codeInput.value.trim()},
            cache: "no-store",
            credentials: "same-origin"
          });
          if (response.status === 401) {
            throw new Error("The authenticator code was not accepted. Check your device time and enter the current code.");
          }
          if (!response.ok) {
            throw new Error("The session could not be released. It may no longer be quarantined.");
          }
          message.textContent = "The session has been released from quarantine.";
          message.className = "alert alert-success";
          form.classList.add("d-none");
        } catch (error) {
          message.textContent = error.message || "The request failed. Please try again.";
          message.className = "alert alert-danger";
          codeInput.value = "";
          codeInput.focus();
        } finally {
          button.disabled = false;
        }
      });
    });
  </script>
</head>
<body>
  <main class="container py-4 py-md-5"><div class="row justify-content-center"><div class="col-12 col-md-9 col-lg-7">
    <h1 class="h2 mb-3">Release quarantined session</h1>
    <p class="text-body-secondary">Enter a current code from an enrolled authenticator to release this session.</p>
    <div id="message" class="alert d-none" role="status" aria-live="polite"></div>
    <section class="card card-body mb-3">
      <h2 class="h5">Executed command</h2>
      <p class="text-body-secondary">The command and its arguments are shown as read-only text.</p>
      <label for="command" class="form-label">Command and arguments</label>
      <textarea id="command" class="form-control font-monospace w-100 mw-100" rows="6" readonly spellcheck="false" aria-describedby="command-status"></textarea>
      <div id="command-status" class="form-text" role="status" aria-live="polite">Loading command…</div>
    </section>
    <form id="release-form" class="card card-body">
      <label for="code" class="form-label">Authenticator code</label>
      <input id="code" name="code" class="form-control mb-3" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required aria-describedby="code-help">
      <div id="code-help" class="form-text mb-3">Your code is checked by the application and is not stored.</div>
      <button class="btn btn-primary" type="submit">Release session</button>
    </form>
  </div></div></main>
</body>
</html>`
