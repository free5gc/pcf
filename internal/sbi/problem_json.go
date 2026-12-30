package sbi

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// problemJSON makes the router send ProblemDetails as application/problem+json (TS 29.501 clause 4.8.2).
// The handlers use c.JSON, which labels every body application/json.
func problemJSON() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Writer = &problemJSONWriter{c.Writer}
		c.Next()
	}
}

type problemJSONWriter struct {
	gin.ResponseWriter
}

func (w *problemJSONWriter) Write(data []byte) (int, error) {
	if !w.Written() && w.Status() >= http.StatusBadRequest && bytes.HasPrefix(data, []byte("{")) &&
		strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		w.Header().Set("Content-Type", "application/problem+json")
	}
	return w.ResponseWriter.Write(data)
}
