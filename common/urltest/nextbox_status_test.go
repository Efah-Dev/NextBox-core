package urltest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	N "github.com/sagernet/sing/common/network"
)

// A test address that answers 5xx is a failed test; any other answer is a
// delay, as before.
func TestURLTestStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		status, _ := strconv.Atoi(request.URL.Query().Get("status"))
		if status == http.StatusFound {
			writer.Header().Set("Location", "/elsewhere")
		}
		writer.WriteHeader(status)
	}))
	defer server.Close()
	for status, works := range map[int]bool{
		http.StatusNoContent:           true,
		http.StatusOK:                  true,
		http.StatusFound:               true,
		http.StatusForbidden:           true,
		http.StatusNotFound:            true,
		http.StatusInternalServerError: false,
		http.StatusBadGateway:          false,
		http.StatusServiceUnavailable:  false,
		http.StatusGatewayTimeout:      false,
	} {
		_, err := URLTest(context.Background(), server.URL+"/?status="+strconv.Itoa(status), N.SystemDialer)
		if works && err != nil {
			t.Errorf("HTTP %d: %v, want a delay", status, err)
		}
		if !works && err == nil {
			t.Errorf("HTTP %d counted as a working outbound", status)
		}
	}
}
