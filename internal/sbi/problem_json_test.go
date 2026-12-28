package sbi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	nfcontext "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/pkg/factory"
)

func TestProblemJSON(t *testing.T) {
	problem := models.ProblemDetails{Status: http.StatusNotFound, Cause: "CONTEXT_NOT_FOUND"}
	for _, tc := range []struct {
		name string
		want string
		send func(c *gin.Context)
	}{
		{"problem", "application/problem+json", func(c *gin.Context) { c.JSON(http.StatusNotFound, problem) }},
		{"success", "application/json; charset=utf-8", func(c *gin.Context) { c.JSON(http.StatusOK, problem) }},
		{"no JSON object", "application/json; charset=utf-8", func(c *gin.Context) { c.JSON(http.StatusNotFound, nil) }},
		{"type already set", "text/plain", func(c *gin.Context) { c.Data(http.StatusNotFound, "text/plain", []byte("{}")) }},
		{"no body", "", func(c *gin.Context) { c.Status(http.StatusNotFound) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/", problemJSON(), tc.send)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
			require.Equal(t, tc.want, response.Header().Get("Content-Type"))
		})
	}
}

func TestServerSendsProblemJSON(t *testing.T) {
	app := &callbackOAuthApp{ctx: &nfcontext.PCFContext{}, cfg: &factory.Config{Configuration: &factory.Configuration{
		Sbi: &factory.Sbi{BindingIPv4: "127.0.0.1", Port: 0},
	}}}
	server, err := NewServer(app, "")
	require.NoError(t, err)
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		factory.PcfSMpolicyCtlResUriPrefix+"/sm-policies", strings.NewReader("{}")))
	require.Equal(t, http.StatusBadRequest, response.Code)
	require.Equal(t, "application/problem+json", response.Header().Get("Content-Type"))
}
