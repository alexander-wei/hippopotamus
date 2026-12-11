package quarantine

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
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

func noStore() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Next()
	}
}

func (this *Controller) ReleaseSessionDetails(c *gin.Context) {
	var uri struct {
		UUID string `uri:"uuid" binding:"required,uuid"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session UUID"})
		return
	}

	var session SessionModel
	if err := this.Db.Where("uuid = ?", uri.UUID).First(&session).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load session"})
		return
	}

	var quarantine QuarantineModel
	if err := this.Db.Where("session_id = ?", session.ID).First(&quarantine).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "session is not quarantined"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load quarantine"})
		return
	}

	command := append([]string{session.Command0}, session.CommandArgs...)
	c.JSON(http.StatusOK, gin.H{
		"uuid":    session.Uuid,
		"command": strings.Join(command, " "),
	})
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
      const authForm = document.getElementById("auth-form");
      const authCode = document.getElementById("auth-code");
      const details = document.getElementById("session-details");
      const sessionStep = document.getElementById("session-step");
      const releaseStep = document.getElementById("release-step");
      const form = document.getElementById("release-form");
      const codeInput = document.getElementById("code");
      const rejectForm = document.getElementById("reject-form");
      const rejectReason = document.getElementById("reject-reason");
      const rejectCode = document.getElementById("reject-code");
      const message = document.getElementById("message");
      const authButton = authForm.querySelector("button");
      const button = form.querySelector("button");
      const rejectButton = rejectForm.querySelector("button");
      const releasePath = window.location.pathname;
      const secureReleasePath = "/secure" + releasePath;
      const detailsEndpoint = secureReleasePath + "/details";
      const allowEndpoint = secureReleasePath.slice(0, -"/release".length) + "/allow";
      const rejectEndpoint = secureReleasePath.slice(0, -"/release".length) + "/reject";

      function showError(error) {
        message.textContent = error;
        message.className = "alert alert-danger";
      }

      authForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        message.className = "alert d-none";
        message.textContent = "";
        authButton.disabled = true;

        try {
          const response = await fetch(detailsEndpoint, {
            method: "POST",
            headers: {"X-TOTP-Passcode": authCode.value.trim()},
            cache: "no-store",
            credentials: "same-origin"
          });
          if (response.status === 401) {
            throw new Error("The authenticator code was not accepted. Check your device time and enter the current code.");
          }
          if (!response.ok) {
            throw new Error("Session details could not be loaded. The session may no longer be quarantined.");
          }
          const session = await response.json();
          document.getElementById("session-uuid").textContent = session.uuid;
          details.value = session.command || "";
          document.getElementById("command-status").textContent = details.value ? "Recorded command loaded." : "No command is recorded for this session.";
          sessionStep.classList.add("d-none");
          releaseStep.classList.remove("d-none");
          message.className = "alert d-none";
          codeInput.focus();
        } catch (error) {
          showError(error.message || "The request failed. Please try again.");
          authCode.value = "";
          authCode.focus();
        } finally {
          authButton.disabled = false;
        }
      });

      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        message.className = "alert d-none";
        message.textContent = "";
        button.disabled = true;

        try {
          const response = await fetch(allowEndpoint, {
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
          rejectForm.classList.add("d-none");
        } catch (error) {
          showError(error.message || "The request failed. Please try again.");
          codeInput.value = "";
          codeInput.focus();
        } finally {
          button.disabled = false;
        }
      });

      rejectForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        message.className = "alert d-none";
        message.textContent = "";
        rejectButton.disabled = true;

        try {
          const response = await fetch(rejectEndpoint, {
            method: "POST",
            headers: {"Content-Type": "application/json", "X-TOTP-Passcode": rejectCode.value.trim()},
            body: JSON.stringify({reason: rejectReason.value.trim()}),
            cache: "no-store",
            credentials: "same-origin"
          });
          if (response.status === 401) {
            throw new Error("The authenticator code was not accepted. Check your device time and enter the current code.");
          }
          if (!response.ok) {
            throw new Error("The session could not be rejected. It may no longer be quarantined.");
          }
          message.textContent = "The session has been rejected. The reason will be printed in the shell terminal.";
          message.className = "alert alert-success";
          form.classList.add("d-none");
          rejectForm.classList.add("d-none");
        } catch (error) {
          showError(error.message || "The request failed. Please try again.");
          rejectCode.value = "";
          rejectCode.focus();
        } finally {
          rejectButton.disabled = false;
        }
      });
    });
  </script>
</head>
<body>
  <main class="container py-4 py-md-5"><div class="row justify-content-center"><div class="col-12 col-md-9 col-lg-7">
    <h1 class="h2 mb-3">Release quarantined session</h1>
    <p class="text-body-secondary">Authenticate with an enrolled authenticator to view session details. A second code is required to release the session.</p>
    <div id="message" class="alert d-none" role="status" aria-live="polite"></div>
    <section id="session-step">
      <form id="auth-form" class="card card-body">
        <label for="auth-code" class="form-label">Authenticator code</label>
        <input id="auth-code" name="auth-code" class="form-control mb-3" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required aria-describedby="auth-code-help">
        <div id="auth-code-help" class="form-text mb-3">Your code is checked by the application and is not stored.</div>
        <button class="btn btn-primary" type="submit">View session details</button>
      </form>
    </section>
    <section id="release-step" class="d-none">
      <div class="card card-body mb-3">
        <h2 class="h5">Session details</h2>
        <dl><dt>Session UUID</dt><dd id="session-uuid" class="font-monospace"></dd></dl>
        <label for="session-details" class="form-label">Command and arguments</label>
        <textarea id="session-details" class="form-control font-monospace w-100 mw-100" rows="6" readonly spellcheck="false" aria-describedby="command-status"></textarea>
        <div id="command-status" class="form-text" role="status" aria-live="polite">Command details are available after authentication.</div>
      </div>
      <form id="release-form" class="card card-body">
        <label for="code" class="form-label">Authenticator code to release</label>
        <input id="code" name="code" class="form-control mb-3" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required aria-describedby="code-help">
        <div id="code-help" class="form-text mb-3">Enter a current authenticator code again to confirm the release.</div>
        <button class="btn btn-primary" type="submit">Release session</button>
      </form>
      <form id="reject-form" class="card card-body mt-3">
        <h2 class="h5">Reject session</h2>
        <label for="reject-reason" class="form-label">Reason for rejection</label>
        <textarea id="reject-reason" name="reason" class="form-control mb-3" rows="3" maxlength="2000" required></textarea>
        <label for="reject-code" class="form-label">Authenticator code to reject</label>
        <input id="reject-code" name="reject-code" class="form-control mb-3" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required>
        <button class="btn btn-outline-danger" type="submit">Reject session</button>
      </form>
    </section>
  </div></div></main>
</body>
</html>`
