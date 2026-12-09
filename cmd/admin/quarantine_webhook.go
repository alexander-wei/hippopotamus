package main

import (
	"net/http"

	"hippopotamus/quarantine"

	"github.com/gin-gonic/gin"
)

type quarantineWebhookConfigRequest struct {
	EndpointURL string            `json:"endpoint_url"`
	Headers     map[string]string `json:"headers"`
}

type quarantineWebhookConfigResponse struct {
	Configured  bool              `json:"configured"`
	EndpointURL string            `json:"endpoint_url"`
	Headers     map[string]string `json:"headers"`
}

func (s *adminServer) getQuarantineWebhookConfig(c *gin.Context) {
	config, configured, err := quarantine.LoadQuarantineWebhookConfig(s.db)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not load quarantine webhook configuration.")
		return
	}
	c.JSON(http.StatusOK, quarantineWebhookConfigResponseFor(config, configured))
}

func (s *adminServer) createQuarantineWebhookConfig(c *gin.Context) {
	config, ok := decodeQuarantineWebhookConfig(c)
	if !ok {
		return
	}
	if err := config.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	_, configured, err := quarantine.LoadQuarantineWebhookConfig(s.db)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not load quarantine webhook configuration.")
		return
	}
	if configured {
		writeError(c, http.StatusConflict, "Quarantine webhook configuration already exists; use PUT to replace it.")
		return
	}
	if err := quarantine.CreateQuarantineWebhookConfig(s.db, config); err != nil {
		writeError(c, http.StatusInternalServerError, "Could not save quarantine webhook configuration.")
		return
	}
	c.JSON(http.StatusCreated, quarantineWebhookConfigResponseFor(config, true))
}

func (s *adminServer) updateQuarantineWebhookConfig(c *gin.Context) {
	config, ok := decodeQuarantineWebhookConfig(c)
	if !ok {
		return
	}
	if err := config.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	if err := quarantine.SaveQuarantineWebhookConfig(s.db, config); err != nil {
		writeError(c, http.StatusInternalServerError, "Could not save quarantine webhook configuration.")
		return
	}
	c.JSON(http.StatusOK, quarantineWebhookConfigResponseFor(config, true))
}

func decodeQuarantineWebhookConfig(c *gin.Context) (quarantine.QuarantineWebhookConfig, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request quarantineWebhookConfigRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide valid quarantine webhook configuration JSON.")
		return quarantine.QuarantineWebhookConfig{}, false
	}
	config := quarantine.QuarantineWebhookConfig{
		EndpointURL: request.EndpointURL,
		Headers:     request.Headers,
	}
	if config.Headers == nil {
		config.Headers = map[string]string{}
	}
	return config, true
}

func quarantineWebhookConfigResponseFor(config quarantine.QuarantineWebhookConfig, configured bool) quarantineWebhookConfigResponse {
	headers := config.Headers
	if headers == nil {
		headers = map[string]string{}
	}
	return quarantineWebhookConfigResponse{
		Configured:  configured,
		EndpointURL: config.EndpointURL,
		Headers:     headers,
	}
}
