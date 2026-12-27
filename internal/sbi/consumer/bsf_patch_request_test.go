package consumer

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// TS 29.521 clauses 4.2.5.2 and 5.2.2.2: the PCF binding patch is a JSON merge patch, a removed
// address set to null.
func TestNewPCFBindingPatchRequest(t *testing.T) {
	req, err := newPCFBindingPatchRequest(context.Background(), "https://bsf.example:8000", "binding-1",
		map[string]any{"ipv4Addr": nil, "ipDomain": nil})
	require.NoError(t, err)

	require.Equal(t, http.MethodPatch, req.Method)
	require.Equal(t, "https://bsf.example:8000/nbsf-management/v1/pcfBindings/binding-1", req.URL.String())
	require.Equal(t, "application/merge-patch+json", req.Header.Get("Content-Type"))
	body, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.JSONEq(t, `{"ipv4Addr":null,"ipDomain":null}`, string(body))
}
