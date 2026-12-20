package main

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hippopotamus/execenv"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type createExecEnvVarRequest struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type updateExecEnvVarRequest struct {
	Name  *string `json:"name"`
	Value *string `json:"value"`
}

func execEnvVarID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		writeError(c, http.StatusBadRequest, "Provide a valid environment-variable ID.")
		return 0, false
	}
	return uint(id), true
}

func (s *adminServer) listExecEnvVars(c *gin.Context) {
	variables, err := execenv.List(s.db)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not list environment variables.")
		return
	}
	c.JSON(http.StatusOK, variables)
}

func (s *adminServer) createExecEnvVar(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request createExecEnvVarRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide valid environment-variable JSON.")
		return
	}
	variable := execenv.EnvironmentVariable{Name: strings.TrimSpace(request.Name), Value: request.Value}
	if err := variable.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	var existing execenv.EnvironmentVariable
	if err := s.db.Where("name = ?", variable.Name).First(&existing).Error; err == nil {
		writeError(c, http.StatusConflict, "An environment variable with that name already exists.")
		return
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, http.StatusInternalServerError, "Could not check the environment-variable name.")
		return
	}
	if err := s.db.Create(&variable).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not save the environment variable.")
		return
	}
	c.JSON(http.StatusCreated, variable)
}

func (s *adminServer) updateExecEnvVar(c *gin.Context) {
	id, ok := execEnvVarID(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request updateExecEnvVarRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide valid environment-variable JSON.")
		return
	}
	if request.Name == nil && request.Value == nil {
		writeError(c, http.StatusBadRequest, "Provide a name or value to update.")
		return
	}
	var variable execenv.EnvironmentVariable
	if err := s.db.First(&variable, id).Error; err != nil {
		writeExecEnvVarLoadError(c, err)
		return
	}
	if request.Name != nil {
		variable.Name = strings.TrimSpace(*request.Name)
	}
	if request.Value != nil {
		variable.Value = *request.Value
	}
	if err := variable.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	var existing execenv.EnvironmentVariable
	if err := s.db.Where("name = ? AND id <> ?", variable.Name, variable.ID).First(&existing).Error; err == nil {
		writeError(c, http.StatusConflict, "An environment variable with that name already exists.")
		return
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, http.StatusInternalServerError, "Could not check the environment-variable name.")
		return
	}
	result := s.db.Model(&variable).Select("Name", "Value").Updates(&variable)
	if result.Error != nil {
		writeError(c, http.StatusInternalServerError, "Could not update the environment variable.")
		return
	}
	if result.RowsAffected == 0 {
		writeError(c, http.StatusNotFound, "Environment variable not found.")
		return
	}
	c.JSON(http.StatusOK, variable)
}

func (s *adminServer) deleteExecEnvVar(c *gin.Context) {
	id, ok := execEnvVarID(c)
	if !ok {
		return
	}
	result := s.db.Delete(&execenv.EnvironmentVariable{}, id)
	if result.Error != nil {
		writeError(c, http.StatusInternalServerError, "Could not delete the environment variable.")
		return
	}
	if result.RowsAffected == 0 {
		writeError(c, http.StatusNotFound, "Environment variable not found.")
		return
	}
	c.Status(http.StatusNoContent)
}

func writeExecEnvVarLoadError(c *gin.Context, err error) {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(c, http.StatusNotFound, "Environment variable not found.")
		return
	}
	writeError(c, http.StatusInternalServerError, "Could not load the environment variable.")
}

type updateExecConfigRequest struct {
	ExecutionUID *uint32 `json:"execution_uid"`
}

func (s *adminServer) getExecConfig(c *gin.Context) {
	config, err := execenv.LoadExecutionConfig(s.db)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not load execution settings.")
		return
	}
	c.JSON(http.StatusOK, config)
}

func (s *adminServer) updateExecConfig(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request updateExecConfigRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide valid execution settings JSON.")
		return
	}
	config := execenv.ExecutionConfig{ExecutionUID: request.ExecutionUID}
	if err := config.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, err.Error())
		return
	}
	if err := execenv.SaveExecutionConfig(s.db, config); err != nil {
		writeError(c, http.StatusInternalServerError, "Could not save execution settings.")
		return
	}
	config, err := execenv.LoadExecutionConfig(s.db)
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not reload execution settings.")
		return
	}
	c.JSON(http.StatusOK, config)
}
