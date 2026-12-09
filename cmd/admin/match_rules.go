package main

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"hippopotamus/common"
	"hippopotamus/quarantine"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type createMatchRuleRequest struct {
	Pattern string       `json:"pattern"`
	Tags    []common.Tag `json:"tags"`
}

type updateMatchRuleRequest struct {
	Pattern *string       `json:"pattern"`
	Tags    *[]common.Tag `json:"tags"`
}

func validateMatchRulePattern(pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return errors.New("pattern must not be empty")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return errors.New("pattern is not a valid regular expression: " + err.Error())
	}
	return nil
}

func matchRuleID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		writeError(c, http.StatusBadRequest, "Provide a valid match-rule ID.")
		return 0, false
	}
	return uint(id), true
}

func (s *adminServer) listMatchRules(c *gin.Context) {
	matchRules := make([]quarantine.MatchModel, 0)
	if err := s.db.Order("id ASC").Find(&matchRules).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not list match rules.")
		return
	}
	c.JSON(http.StatusOK, matchRules)
}

func (s *adminServer) getMatchRule(c *gin.Context) {
	id, ok := matchRuleID(c)
	if !ok {
		return
	}
	var matchRule quarantine.MatchModel
	if err := s.db.First(&matchRule, id).Error; err != nil {
		writeMatchRuleLoadError(c, err)
		return
	}
	c.JSON(http.StatusOK, matchRule)
}

func (s *adminServer) createMatchRule(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request createMatchRuleRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide valid match-rule JSON.")
		return
	}
	if err := validateMatchRulePattern(request.Pattern); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	tags := request.Tags
	if tags == nil {
		tags = make([]common.Tag, 0)
	}
	if err := (common.Tags{Tags: tags}).Validate(); err != nil {
		writeError(c, http.StatusBadRequest, "Invalid match-rule tags: "+err.Error())
		return
	}

	matchRule := quarantine.MatchModel{
		Pattern: request.Pattern,
		Tags:    common.Tags{Tags: tags},
	}
	if err := s.db.Create(&matchRule).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not save match rule.")
		return
	}
	c.JSON(http.StatusCreated, matchRule)
}

func (s *adminServer) updateMatchRule(c *gin.Context) {
	id, ok := matchRuleID(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request updateMatchRuleRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide valid match-rule JSON.")
		return
	}
	if request.Pattern == nil && request.Tags == nil {
		writeError(c, http.StatusBadRequest, "Provide a pattern or tags to update.")
		return
	}
	if request.Pattern != nil {
		if err := validateMatchRulePattern(*request.Pattern); err != nil {
			writeError(c, http.StatusBadRequest, err.Error())
			return
		}
	}
	if request.Tags != nil {
		if err := (common.Tags{Tags: *request.Tags}).Validate(); err != nil {
			writeError(c, http.StatusBadRequest, "Invalid match-rule tags: "+err.Error())
			return
		}
	}

	var matchRule quarantine.MatchModel
	if err := s.db.First(&matchRule, id).Error; err != nil {
		writeMatchRuleLoadError(c, err)
		return
	}
	if request.Pattern != nil {
		matchRule.Pattern = *request.Pattern
	}
	if request.Tags != nil {
		matchRule.Tags.Tags = *request.Tags
		if matchRule.Tags.Tags == nil {
			matchRule.Tags.Tags = make([]common.Tag, 0)
		}
	}

	result := s.db.Model(&matchRule).Select("Pattern", "Tags").Updates(&matchRule)
	if result.Error != nil {
		writeError(c, http.StatusInternalServerError, "Could not update match rule.")
		return
	}
	if result.RowsAffected == 0 {
		writeError(c, http.StatusNotFound, "Match rule not found.")
		return
	}
	c.JSON(http.StatusOK, matchRule)
}

func (s *adminServer) deleteMatchRule(c *gin.Context) {
	id, ok := matchRuleID(c)
	if !ok {
		return
	}
	result := s.db.Delete(&quarantine.MatchModel{}, id)
	if result.Error != nil {
		writeError(c, http.StatusInternalServerError, "Could not delete match rule.")
		return
	}
	if result.RowsAffected == 0 {
		writeError(c, http.StatusNotFound, "Match rule not found.")
		return
	}
	c.Status(http.StatusNoContent)
}

func writeMatchRuleLoadError(c *gin.Context, err error) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, http.StatusNotFound, "Match rule not found.")
		return
	}
	writeError(c, http.StatusInternalServerError, "Could not load match rule.")
}
