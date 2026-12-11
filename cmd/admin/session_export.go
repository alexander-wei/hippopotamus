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
	defaultSessionCSVBufferSize = 32 * 1024 * 1024
	sessionExportBatch          = 100
)

var sessionCSVModelFields = []string{"ID", "Uuid", "Command0", "CommandArgs", "Tags", "CreatedAt", "UpdatedAt"}

func (s *adminServer) exportSessions(c *gin.Context) {
	key, value, ok := tagFilters(c)
	if !ok {
		return
	}
	header, err := sessionCSVHeaders(s.db)
	if err != nil {
		slog.Error("Could not read session model fields for CSV export", "error", err)
		writeError(c, http.StatusInternalServerError, "Could not export sessions.")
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
	bufferSize := s.sessionExportBufferSize
	if bufferSize <= 0 {
		bufferSize = defaultSessionCSVBufferSize
	}
	buffer := bufio.NewWriterSize(c.Writer, bufferSize)
	writer := csv.NewWriter(buffer)
	if err := writer.Write(header); err != nil {
		writeSessionExportError(c, err)
		return
	}

	var sessions []quarantine.SessionModel
	err = query.WithContext(c.Request.Context()).FindInBatches(&sessions, sessionExportBatch, func(_ *gorm.DB, _ int) error {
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

func sessionCSVHeaders(db *gorm.DB) ([]string, error) {
	statement := &gorm.Statement{DB: db}
	if err := statement.Parse(&quarantine.SessionModel{}); err != nil {
		return nil, err
	}
	header := make([]string, 0, len(sessionCSVModelFields))
	for _, name := range sessionCSVModelFields {
		field := statement.Schema.LookUpField(name)
		if field == nil {
			return nil, fmt.Errorf("session model has no field %q", name)
		}
		header = append(header, field.DBName)
	}
	return header, nil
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
