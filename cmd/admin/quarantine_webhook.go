package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hippopotamus/quarantine"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type quarantineWebhookConfigRequest struct {
	EndpointURL     string            `json:"endpoint_url"`
	Headers         map[string]string `json:"headers"`
	MessageTemplate *string           `json:"message_template"`
}

type quarantineWebhookPreviewRequest struct {
	MessageTemplate string `json:"message_template"`
}

type quarantineWebhookPreviewEvent struct {
	Event         string    `json:"event"`
	OccurredAt    time.Time `json:"occurred_at"`
	SessionID     string    `json:"session_id"`
	Msg           string    `json:"msg"`
	ServerDetails string    `json:"server_details"`
	ServerAddress string    `json:"server_address"`
	IPAddress     string    `json:"ip_address"`
	UserIPAddress string    `json:"user_ip_address"`
}

func (s *adminServer) previewQuarantineWebhook(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request quarantineWebhookPreviewRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide a valid webhook message template.")
		return
	}
	if len(request.MessageTemplate) > 8192 {
		writeError(c, http.StatusBadRequest, "Message template must be at most 8192 bytes.")
		return
	}
	var latest quarantine.QuarantineModel
	if err := s.db.Preload("Session").Order("id DESC").First(&latest).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, http.StatusInternalServerError, "Could not load a quarantine session for the webhook preview.")
		return
	}
	sessionUUID := latest.Session.Uuid
	commandLine := strings.Join(append([]string{latest.Session.Command0}, latest.Session.CommandArgs...), " ")
	adminIPAddress := adminAppIPAddress(s.listenerAddr, c.Request)
	message, err := quarantine.RenderQuarantineWebhookMessageForPreview(request.MessageTemplate, sessionUUID, commandLine, adminIPAddress)
	if err != nil {
		writeError(c, http.StatusBadRequest, "Message template must use valid Go template syntax.")
		return
	}
	event := quarantineWebhookPreviewEvent{
		Event: "session.quarantined", OccurredAt: time.Now().UTC(),
		SessionID: sessionUUID, Msg: message, IPAddress: adminIPAddress,
	}
	body, err := json.MarshalIndent(event, "", "  ")
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not render the webhook preview.")
		return
	}
	unavailable := []string{"ServerDetails", "ServerAddress", "UserIPAddress", "ReleasePort"}
	adminIPSource := "The preview uses the admin app listener IP for IPAddress (not the browser client's IP)."
	if adminIPAddress == "" {
		unavailable = append(unavailable, "IPAddress")
		adminIPSource = "The admin app IP could not be resolved for this preview."
	}
	commandSource := "The preview uses the most recent quarantined session's command line for Cmd."
	if commandLine == "" {
		unavailable = append(unavailable, "Cmd")
		commandSource = "No recorded command line is available for Cmd in this preview."
	}
	source := "No quarantined session is available; SessionID and session-based values are unavailable. " + adminIPSource + " ReleasePort is unavailable until a quarantined application's release listener is bound. " + commandSource
	if sessionUUID != "" {
		source = "Uses the most recent quarantined session (" + sessionUUID + ") for session-based values. " + adminIPSource + " ReleasePort is unavailable until a quarantined application's release listener is bound. " + commandSource
	} else {
		unavailable = append(unavailable, "ReleaseURL", "Session")
	}
	c.JSON(http.StatusOK, gin.H{"body": json.RawMessage(body), "source": source, "unavailable_values": unavailable})
}

func adminAppIPAddress(listenerAddr net.Addr, request *http.Request) string {
	if address, ok := listenerAddr.(*net.TCPAddr); ok {
		if !address.IP.IsUnspecified() {
			return address.IP.String()
		}
		if ip := firstAdminAppInterfaceIP(); ip != "" {
			return ip
		}
	}
	// Tests and embedded handlers may not have a listener address. In that case,
	// accept only a literal host IP; never mistake the browser's RemoteAddr for
	// the admin app address.
	host := request.Host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	} else {
		host = strings.Trim(host, "[]")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return ""
}

func firstAdminAppInterfaceIP() string {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
			return ip.String()
		}
	}
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
			return ip.String()
		}
	}
	return ""
}

func (s *adminServer) listQuarantineWebhookConfigs(c *gin.Context) {
	configs, err := quarantine.LoadQuarantineWebhookConfigs(s.db)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not load quarantine webhook configurations.")
		return
	}
	c.JSON(http.StatusOK, configs)
}

func (s *adminServer) createQuarantineWebhookConfig(c *gin.Context) {
	config, _, ok := decodeQuarantineWebhookConfig(c)
	if !ok {
		return
	}
	if err := config.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := quarantine.CreateQuarantineWebhookConfig(s.db, config)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not save quarantine webhook configuration.")
		return
	}
	c.JSON(http.StatusCreated, saved)
}

func (s *adminServer) updateQuarantineWebhookConfig(c *gin.Context) {
	id, ok := quarantineWebhookID(c)
	if !ok {
		return
	}
	config, templateProvided, ok := decodeQuarantineWebhookConfig(c)
	if !ok {
		return
	}
	config.ID = id
	if !templateProvided {
		configs, err := quarantine.LoadQuarantineWebhookConfigs(s.db)
		if err != nil {
			writeError(c, http.StatusInternalServerError, "Could not load quarantine webhook configurations.")
			return
		}
		found := false
		for _, saved := range configs {
			if saved.ID == id {
				config.MessageTemplate = saved.MessageTemplate
				found = true
				break
			}
		}
		if !found {
			writeError(c, http.StatusNotFound, "Quarantine webhook configuration not found.")
			return
		}
	}
	if err := config.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	if err := quarantine.SaveQuarantineWebhookConfig(s.db, config); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(c, http.StatusNotFound, "Quarantine webhook configuration not found.")
			return
		}
		writeError(c, http.StatusInternalServerError, "Could not save quarantine webhook configuration.")
		return
	}
	c.JSON(http.StatusOK, config)
}

func (s *adminServer) deleteQuarantineWebhookConfig(c *gin.Context) {
	id, ok := quarantineWebhookID(c)
	if !ok {
		return
	}
	if err := quarantine.DeleteQuarantineWebhookConfig(s.db, id); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(c, http.StatusNotFound, "Quarantine webhook configuration not found.")
			return
		}
		writeError(c, http.StatusInternalServerError, "Could not delete quarantine webhook configuration.")
		return
	}
	c.Status(http.StatusNoContent)
}

func quarantineWebhookID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 || uint64(uint(id)) != id {
		writeError(c, http.StatusBadRequest, "Provide a valid quarantine webhook ID.")
		return 0, false
	}
	return uint(id), true
}

func decodeQuarantineWebhookConfig(c *gin.Context) (quarantine.QuarantineWebhookConfig, bool, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request quarantineWebhookConfigRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide valid quarantine webhook configuration JSON.")
		return quarantine.QuarantineWebhookConfig{}, false, false
	}
	headers := request.Headers
	if headers == nil {
		headers = map[string]string{}
	}
	config := quarantine.QuarantineWebhookConfig{
		EndpointURL: request.EndpointURL,
		Headers:     headers,
	}
	if request.MessageTemplate != nil {
		config.MessageTemplate = *request.MessageTemplate
	}
	return config, request.MessageTemplate != nil, true
}
