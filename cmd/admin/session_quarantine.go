package main

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	util "hippopotamus"
	"hippopotamus/common"
	"hippopotamus/quarantine"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	defaultPageSize = 20
	maxPageSize     = 100
)

var (
	sessionUUIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	orderColumnPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

type pageOptions struct {
	page      int
	pageSize  int
	order     string
	direction string
}

type pageResponse[T any] struct {
	Items    []T `json:"items"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
	Total    int `json:"total"`
}

type updateTagsRequest struct {
	Tags *[]common.Tag `json:"tags"`
}

func parsePageOptions(c *gin.Context) (pageOptions, bool) {
	options := pageOptions{page: 1, pageSize: defaultPageSize}
	if value := c.Query("page"); value != "" {
		page, err := strconv.Atoi(value)
		if err != nil || page < 1 {
			writeError(c, http.StatusBadRequest, "Page must be a positive integer.")
			return pageOptions{}, false
		}
		options.page = page
	}
	if value := c.Query("page_size"); value != "" {
		pageSize, err := strconv.Atoi(value)
		if err != nil || pageSize < 1 || pageSize > maxPageSize {
			writeError(c, http.StatusBadRequest, fmt.Sprintf("Page size must be between 1 and %d.", maxPageSize))
			return pageOptions{}, false
		}
		options.pageSize = pageSize
	}
	options.order = c.Query("order")
	options.direction = strings.ToUpper(c.Query("direction"))
	if options.order == "" {
		if options.direction != "" {
			writeError(c, http.StatusBadRequest, "An order field is required when specifying a direction.")
			return pageOptions{}, false
		}
		return options, true
	}
	if !orderColumnPattern.MatchString(options.order) {
		writeError(c, http.StatusBadRequest, "Order must be a valid column name.")
		return pageOptions{}, false
	}
	if options.direction == "" {
		options.direction = "ASC"
	}
	if options.direction != "ASC" && options.direction != "DESC" {
		writeError(c, http.StatusBadRequest, "Direction must be ASC or DESC.")
		return pageOptions{}, false
	}
	return options, true
}

func applyPageOrder(query *gorm.DB, options pageOptions) *gorm.DB {
	column := options.order
	if column == "" {
		column = "id"
	}
	return query.Order(clause.OrderByColumn{Column: clause.Column{Name: column}, Desc: options.direction == "DESC"})
}

func paginate[T any](items []T, options pageOptions) pageResponse[T] {
	total := len(items)
	start := total
	if options.page-1 <= total/options.pageSize {
		start = (options.page - 1) * options.pageSize
	}
	if start > total {
		start = total
	}
	end := start + options.pageSize
	if end > total {
		end = total
	}
	return pageResponse[T]{Items: items[start:end], Page: options.page, PageSize: options.pageSize, Total: total}
}

func tagFilters(c *gin.Context) (string, string, bool) {
	key, value := c.Query("tag_key"), c.Query("tag_value")
	if key == "" && value != "" {
		writeError(c, http.StatusBadRequest, "A tag key is required when filtering by tag value.")
		return "", "", false
	}
	return key, value, true
}

func matchesTags(tags common.Tags, key, value string) bool {
	if key == "" && value == "" {
		return true
	}
	for _, tag := range tags.Tags {
		if tag.Key == key && (value == "" || tag.Value == value) {
			return true
		}
	}
	return false
}

func validSessionUUID(value string) bool {
	return sessionUUIDPattern.MatchString(value)
}

func sessionID(c *gin.Context) (string, bool) {
	value := c.Param("uuid")
	if !validSessionUUID(value) {
		writeError(c, http.StatusBadRequest, "Provide a valid session UUID.")
		return "", false
	}
	return value, true
}

func quarantineID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, strconv.IntSize)
	if err != nil || id == 0 {
		writeError(c, http.StatusBadRequest, "Provide a valid quarantine ID.")
		return 0, false
	}
	return uint(id), true
}

func (s *adminServer) listSessions(c *gin.Context) {
	options, ok := parsePageOptions(c)
	if !ok {
		return
	}
	var sessions []quarantine.SessionModel
	query := applyPageOrder(s.db, options)
	if uuid := c.Query("uuid"); uuid != "" {
		if !validSessionUUID(uuid) {
			writeError(c, http.StatusBadRequest, "Provide a valid session UUID filter.")
			return
		}
		query = query.Where("uuid = ?", uuid)
	}
	if err := query.Find(&sessions).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not list sessions.")
		return
	}
	key, value, ok := tagFilters(c)
	if !ok {
		return
	}
	filtered := make([]quarantine.SessionModel, 0, len(sessions))
	for _, session := range sessions {
		if matchesTags(session.Tags, key, value) {
			filtered = append(filtered, session)
		}
	}
	c.JSON(http.StatusOK, paginate(filtered, options))
}

func (s *adminServer) getSession(c *gin.Context) {
	uuid, ok := sessionID(c)
	if !ok {
		return
	}
	var session quarantine.SessionModel
	if err := s.db.Where("uuid = ?", uuid).First(&session).Error; err != nil {
		writeRecordLoadError(c, err, "Session")
		return
	}
	c.JSON(http.StatusOK, session)
}

func (s *adminServer) updateSessionTags(c *gin.Context) {
	uuid, ok := sessionID(c)
	if !ok {
		return
	}
	tags, ok := decodeTagsUpdate(c, "session")
	if !ok {
		return
	}
	var session quarantine.SessionModel
	if err := s.db.Where("uuid = ?", uuid).First(&session).Error; err != nil {
		writeRecordLoadError(c, err, "Session")
		return
	}
	session.Tags.Tags = tags
	if err := s.db.Model(&session).Select("Tags").Updates(&session).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not update session tags.")
		return
	}
	c.JSON(http.StatusOK, session)
}

func (s *adminServer) releaseSession(c *gin.Context) {
	uuid, ok := sessionID(c)
	if !ok {
		return
	}
	session, err := (&quarantine.Controller{Session: util.Session{Db: s.db}}).ReleaseSession(uuid)
	if err != nil {
		if errors.Is(err, quarantine.ErrSessionNotFound) {
			writeError(c, http.StatusNotFound, "Session not found.")
			return
		}
		if errors.Is(err, quarantine.ErrSessionNotQuarantined) {
			writeError(c, http.StatusNotFound, "Session is not quarantined.")
			return
		}
		writeError(c, http.StatusInternalServerError, "Could not release session.")
		return
	}
	c.JSON(http.StatusOK, session)
}

func (s *adminServer) rejectSession(c *gin.Context) {
	uuid, ok := sessionID(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request struct {
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, quarantine.ErrInvalidRejectReason.Error())
		return
	}

	session, err := (&quarantine.Controller{Session: util.Session{Db: s.db}}).RejectQuarantinedSession(uuid, request.Reason)
	if err != nil {
		if errors.Is(err, quarantine.ErrInvalidRejectReason) {
			writeError(c, http.StatusBadRequest, quarantine.ErrInvalidRejectReason.Error())
			return
		}
		if errors.Is(err, quarantine.ErrSessionNotFound) || errors.Is(err, quarantine.ErrSessionNotQuarantined) {
			writeError(c, http.StatusNotFound, "Session not found or is no longer quarantined.")
			return
		}
		if errors.Is(err, quarantine.ErrSessionLoadFailure) {
			writeError(c, http.StatusInternalServerError, "Could not load session.")
			return
		}
		writeError(c, http.StatusInternalServerError, "Could not reject session.")
		return
	}
	c.JSON(http.StatusOK, session)
}

func (s *adminServer) listQuarantines(c *gin.Context) {
	options, ok := parsePageOptions(c)
	if !ok {
		return
	}
	var quarantines []quarantine.QuarantineModel
	query := applyPageOrder(s.db, options).Preload("Session").Preload("Match")
	if value := c.Query("session_id"); value != "" {
		id, err := strconv.ParseUint(value, 10, strconv.IntSize)
		if err != nil || id == 0 {
			writeError(c, http.StatusBadRequest, "Provide a valid session ID filter.")
			return
		}
		query = query.Where("session_id = ?", uint(id))
	}
	if err := query.Find(&quarantines).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not list quarantines.")
		return
	}
	sessionUUID := c.Query("session_uuid")
	if sessionUUID != "" && !validSessionUUID(sessionUUID) {
		writeError(c, http.StatusBadRequest, "Provide a valid session UUID filter.")
		return
	}
	key, value, ok := tagFilters(c)
	if !ok {
		return
	}
	filtered := make([]quarantine.QuarantineModel, 0, len(quarantines))
	for _, item := range quarantines {
		if sessionUUID != "" && item.Session.Uuid != sessionUUID {
			continue
		}
		if matchesTags(item.Tags, key, value) {
			filtered = append(filtered, item)
		}
	}
	c.JSON(http.StatusOK, paginate(filtered, options))
}

func (s *adminServer) getQuarantine(c *gin.Context) {
	id, ok := quarantineID(c)
	if !ok {
		return
	}
	var item quarantine.QuarantineModel
	if err := s.db.Preload("Session").Preload("Match").First(&item, id).Error; err != nil {
		writeRecordLoadError(c, err, "Quarantine")
		return
	}
	c.JSON(http.StatusOK, item)
}

func (s *adminServer) updateQuarantineTags(c *gin.Context) {
	id, ok := quarantineID(c)
	if !ok {
		return
	}
	tags, ok := decodeTagsUpdate(c, "quarantine")
	if !ok {
		return
	}
	var item quarantine.QuarantineModel
	if err := s.db.First(&item, id).Error; err != nil {
		writeRecordLoadError(c, err, "Quarantine")
		return
	}
	item.Tags.Tags = tags
	if err := s.db.Model(&item).Select("Tags").Updates(&item).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not update quarantine tags.")
		return
	}
	if err := s.db.Preload("Session").Preload("Match").First(&item, id).Error; err != nil {
		writeRecordLoadError(c, err, "Quarantine")
		return
	}
	c.JSON(http.StatusOK, item)
}

func decodeTagsUpdate(c *gin.Context, entity string) ([]common.Tag, bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request updateTagsRequest
	if err := c.ShouldBindJSON(&request); err != nil || request.Tags == nil {
		writeError(c, http.StatusBadRequest, "Provide a tags array.")
		return nil, false
	}
	tags := *request.Tags
	if err := (common.Tags{Tags: tags}).Validate(); err != nil {
		writeError(c, http.StatusBadRequest, "Invalid "+entity+" tags: "+err.Error())
		return nil, false
	}
	if tags == nil {
		tags = make([]common.Tag, 0)
	}
	return tags, true
}

func writeRecordLoadError(c *gin.Context, err error, entity string) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, http.StatusNotFound, entity+" not found.")
		return
	}
	writeError(c, http.StatusInternalServerError, "Could not load "+strings.ToLower(entity)+".")
}
