package quarantine

import (
	"crypto/sha256"
	"encoding/base64"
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
	c.Header("Content-Security-Policy", releaseSessionPageContentSecurityPolicy())
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(releaseSessionPage))
}

func releaseSessionPageContentSecurityPolicy() string {
	styleSource := ""
	const styleTag = "<style>"
	if start := strings.Index(releaseSessionPage, styleTag); start >= 0 {
		start += len(styleTag)
		if end := strings.Index(releaseSessionPage[start:], "</style>"); end >= 0 {
			hash := sha256.Sum256([]byte(releaseSessionPage[start : start+end]))
			styleSource = "'sha256-" + base64.StdEncoding.EncodeToString(hash[:]) + "' "
		}
	}
	return "default-src 'none'; style-src " + styleSource + "https://cdn.jsdelivr.net; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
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
	matchedRules := quarantine.MatchRuleSnapshots
	if matchedRules == nil {
		matchedRules = make([]MatchRuleSnapshot, 0)
	}
	c.JSON(http.StatusOK, gin.H{
		"uuid":          session.Uuid,
		"command":       strings.Join(command, " "),
		"matched_rules": matchedRules,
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
  <style>
    .command-display {
      max-height: 16rem;
      overflow: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
    }

    dialog {
      border: 0;
      border-radius: .75rem;
      box-shadow: 0 1rem 3rem #0003;
      max-inline-size: min(42rem, calc(100vw - 1rem));
      inline-size: calc(100% - 1rem);
      max-block-size: 90vh;
      max-block-size: 90dvh;
      overflow: auto;
      padding: 1rem;
    }

    dialog::backdrop {
      background: #10182888;
    }

    #command-dialog-content {
      max-height: 65vh;
      max-height: 65dvh;
      overflow: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
  </style>
  <script>
    document.addEventListener("DOMContentLoaded", () => {
      const authForm = document.getElementById("auth-form");
      const authCode = document.getElementById("auth-code");
      const details = document.getElementById("session-details");
      const matchRuleDetails = document.getElementById("match-rule-details");
      const enlargeCommand = document.getElementById("enlarge-command");
      const commandDialog = document.getElementById("command-dialog");
      const dialogCommand = document.getElementById("command-dialog-content");
      const closeCommandDialog = document.getElementById("close-command-dialog");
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
      const viewTokenEndpoint = "/api/quarantine-view/token/" + encodeURIComponent(window.location.pathname.split("/")[2]);
      const detailsEndpoint = secureReleasePath + "/details";
      const allowEndpoint = secureReleasePath.slice(0, -"/release".length) + "/allow";
      const rejectEndpoint = secureReleasePath.slice(0, -"/release".length) + "/reject";

      function showError(error) {
        message.textContent = error;
        message.className = "alert alert-danger";
      }

      function renderMatchRules(rules) {
        matchRuleDetails.replaceChildren();
        if (!Array.isArray(rules) || rules.length === 0) {
          const empty = document.createElement("p");
          empty.className = "text-body-secondary mb-0";
          empty.textContent = "No recorded match-rule details are available for this quarantine.";
          matchRuleDetails.append(empty);
          return;
        }

        const list = document.createElement("ul");
        list.className = "list-group";
        for (const rule of rules) {
          const item = document.createElement("li");
          item.className = "list-group-item";

          const heading = document.createElement("h3");
          heading.className = "h6";
          heading.textContent = "Match rule #" + rule.id;
          item.append(heading);

          const patternLabel = document.createElement("div");
          patternLabel.className = "fw-semibold";
          patternLabel.textContent = "Pattern";
          item.append(patternLabel);
          const pattern = document.createElement("code");
          pattern.className = "d-block text-break mb-2";
          pattern.textContent = typeof rule.pattern === "string" ? rule.pattern : "";
          item.append(pattern);

          const tagsLabel = document.createElement("div");
          tagsLabel.className = "fw-semibold";
          tagsLabel.textContent = "Tags";
          item.append(tagsLabel);
          const tags = document.createElement("ul");
          tags.className = "mb-0";
          if (Array.isArray(rule.tags) && rule.tags.length > 0) {
            for (const tag of rule.tags) {
              const tagItem = document.createElement("li");
              tagItem.textContent = tag.key + ": " + tag.value;
              tags.append(tagItem);
            }
          } else {
            const noTags = document.createElement("li");
            noTags.textContent = "No tags";
            tags.append(noTags);
          }
          item.append(tags);
          list.append(item);
        }
        matchRuleDetails.append(list);
      }

      function showSessionDetails(session) {
        authCode.value = "";
        document.getElementById("session-uuid").textContent = session.uuid;
        const command = session.command || "";
        details.value = command;
        renderMatchRules(session.matched_rules);
        dialogCommand.textContent = command;
        enlargeCommand.disabled = !command;
        document.getElementById("command-status").textContent = command ? "Recorded command loaded." : "No command is recorded for this session.";
        sessionStep.classList.add("d-none");
        releaseStep.classList.remove("d-none");
        message.className = "alert d-none";
        codeInput.focus();
      }

      async function checkExistingViewCookie() {
        try {
          const response = await fetch(detailsEndpoint, {
            method: "POST",
            cache: "no-store",
            credentials: "same-origin"
          });
          if (response.status === 401) {
            sessionStep.classList.remove("d-none");
            authCode.focus();
            return;
          }
          if (!response.ok) {
            throw new Error("Session details could not be loaded. The session may no longer be quarantined.");
          }
          showSessionDetails(await response.json());
        } catch (error) {
          sessionStep.classList.remove("d-none");
          showError(error.message || "Could not check existing view authorization. Authenticate with TOTP or reload.");
          authCode.focus();
        }
      }

      enlargeCommand.addEventListener("click", () => {
        dialogCommand.textContent = details.value;
        commandDialog.showModal();
        closeCommandDialog.focus();
      });
      closeCommandDialog.addEventListener("click", () => commandDialog.close());
      commandDialog.addEventListener("close", () => enlargeCommand.focus());

      authForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        message.className = "alert d-none";
        message.textContent = "";
        authButton.disabled = true;

        try {
          const tokenResponse = await fetch(viewTokenEndpoint, {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({code: authCode.value.trim()}),
            cache: "no-store",
            credentials: "same-origin"
          });
          if (tokenResponse.status === 401) {
            throw new Error("The authenticator code was not accepted. Check your device time and enter the current code.");
          }
          if (tokenResponse.status === 426) {
            throw new Error("Secure HTTPS is required to view quarantined session details.");
          }
          if (!tokenResponse.ok) {
            throw new Error("View authorization could not be issued. Check your code and try again.");
          }

          const detailsHeaders = tokenResponse.headers.get("X-Quarantine-View-Auth") === "totp"
            ? {"X-TOTP-Passcode": authCode.value.trim()}
            : {};
          const response = await fetch(detailsEndpoint, {
            method: "POST",
            headers: detailsHeaders,
            cache: "no-store",
            credentials: "same-origin"
          });
          if (response.status === 401) {
            sessionStep.classList.remove("d-none");
            releaseStep.classList.add("d-none");
            throw new Error("Your view authorization expired or was not accepted. Enter a current authenticator code to try again.");
          }
          if (!response.ok) {
            throw new Error("Session details could not be loaded. The session may no longer be quarantined.");
          }
          showSessionDetails(await response.json());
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

      checkExistingViewCookie();
    });
  </script>
</head>
<body>
  <main class="container py-4 py-md-5"><div class="row justify-content-center"><div class="col-12 col-md-9 col-lg-7">
    <h1 class="h2 mb-3">Release quarantined session</h1>
    <p class="text-body-secondary">An existing view authorization may load session details without another code. Otherwise, authenticate with an enrolled authenticator. A second code is required to release the session.</p>
    <div id="message" class="alert d-none" role="status" aria-live="polite"></div>
    <section id="session-step" class="d-none">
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
        <div class="d-flex flex-column flex-sm-row justify-content-between align-items-sm-center gap-2 mb-2">
          <label for="session-details" class="form-label mb-0">Command and arguments</label>
          <button id="enlarge-command" class="btn btn-outline-secondary btn-sm align-self-start align-self-sm-auto" type="button" aria-haspopup="dialog" aria-controls="command-dialog" disabled>Enlarge command</button>
        </div>
        <textarea id="session-details" class="command-display form-control font-monospace mb-2" rows="6" wrap="soft" readonly spellcheck="false" aria-describedby="command-status"></textarea>
        <div id="command-status" class="form-text" role="status" aria-live="polite">Command details are available after authentication.</div>
      </div>
      <dialog id="command-dialog" aria-labelledby="command-dialog-title">
        <div class="d-flex justify-content-between align-items-start gap-3 mb-3">
          <h2 id="command-dialog-title" class="h5 mb-0">Command and arguments</h2>
          <button id="close-command-dialog" class="btn btn-outline-secondary" type="button" autofocus>Close</button>
        </div>
        <pre id="command-dialog-content" class="border rounded bg-light p-3 font-monospace mb-0" role="region" aria-labelledby="command-dialog-title" tabindex="0"></pre>
      </dialog>
      <section class="card card-body mb-3" aria-labelledby="match-rule-title">
        <h2 id="match-rule-title" class="h5">Why this session was quarantined</h2>
        <div id="match-rule-details" aria-live="polite"></div>
      </section>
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
