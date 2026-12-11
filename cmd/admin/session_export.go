package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"hippopotamus/quarantine"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	sessionCSVBufferSize = 32 * 1024 * 1024
	sessionExportBatch   = 100
)

var sessionCSVHeader = []string{
	"id", "uuid", "command", "command_args", "tags", "created_at", "updated_at",
}

func (s *adminServer) exportSessions(c *gin.Context) {
	key, value, ok := tagFilters(c)
	if !ok {
		return
	}
	query := s.db.Order("id ASC")
	if uuid := c.Query("uuid"); uuid != "" {
		if !validSessionUUID(uuid) {
			writeError(c, http.StatusBadRequest, "Provide a valid session UUID filter.")
			return
		}
		query = query.Where("uuid = ?", uuid)
	}

	c.Header("Cache-Control", "no-store")
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="sessions.csv"`)
	buffer := bufio.NewWriterSize(c.Writer, sessionCSVBufferSize)
	writer := csv.NewWriter(buffer)
	if err := writer.Write(sessionCSVHeader); err != nil {
		writeSessionExportError(c, err)
		return
	}

	var sessions []quarantine.SessionModel
	err := query.WithContext(c.Request.Context()).FindInBatches(&sessions, sessionExportBatch, func(_ *gorm.DB, _ int) error {
		for _, session := range sessions {
			if !matchesTags(session.Tags, key, value) {
				continue
			}
			record, err := sessionCSVRecord(session)
			if err != nil {
				return err
			}
			if err := writer.Write(record); err != nil {
				return err
			}
		}
		return writer.Error()
	}).Error
	if err == nil {
		writer.Flush()
		err = writer.Error()
	}
	if err == nil {
		err = buffer.Flush()
	}
	if err != nil {
		writeSessionExportError(c, err)
	}
}

func sessionCSVRecord(session quarantine.SessionModel) ([]string, error) {
	commandArgs, err := json.Marshal(session.CommandArgs)
	if err != nil {
		return nil, fmt.Errorf("encode session command arguments: %w", err)
	}
	tags, err := json.Marshal(session.Tags.Tags)
	if err != nil {
		return nil, fmt.Errorf("encode session tags: %w", err)
	}
	return []string{
		strconv.FormatUint(uint64(session.ID), 10),
		session.Uuid,
		session.Command0,
		string(commandArgs),
		string(tags),
		session.CreatedAt.Format(time.RFC3339Nano),
		session.UpdatedAt.Format(time.RFC3339Nano),
	}, nil
}

func writeSessionExportError(c *gin.Context, err error) {
	if !c.Writer.Written() {
		writeError(c, http.StatusInternalServerError, "Could not export sessions.")
		return
	}
	slog.Error("Could not finish streaming sessions CSV", "error", err)
	c.Abort()
}
