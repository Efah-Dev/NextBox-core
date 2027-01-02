package urltest

import (
	"net/http"

	E "github.com/sagernet/sing/common/exceptions"
)

// NextBox: what the test address answered counts. Upstream takes any HTTP
// response as a working outbound, also a 502 or 503 (a relay in front of a
// dead server, a gateway that is down): an automatic group then held such a
// member for usable and could pick it, while the apps' own tests, which have
// always refused a 5xx, showed the same node as failed. Other answers (204,
// a redirect, 403, 404) still say that the outbound carried a request.
func checkStatus(response *http.Response) error {
	if response.StatusCode >= http.StatusInternalServerError {
		return E.New("HTTP ", response.StatusCode)
	}
	return nil
}
