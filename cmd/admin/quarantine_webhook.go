package main

import (
	"errors"
	"net/http"
	"strconv"

	"hippopotamus/quarantine"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type quarantineWebhookConfigRequest struct {
	EndpointURL     string            `json:"endpoint_url"`
	Headers         map[string]string `json:"headers"`
	MessageTemplate *string           `json:"message_template"`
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
