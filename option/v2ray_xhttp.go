package option

// NextBox-core: options of the XHTTP (SplitHTTP) transport. sing-box has no
// such transport; the names follow Xray-core's, written in sing-box's style.

import (
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/schema"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

type V2RayXHTTPOptions struct {
	Host    string               `json:"host,omitempty"`
	Path    string               `json:"path,omitempty"`
	Mode    string               `json:"mode,omitempty"`
	Headers badoption.HTTPHeader `json:"headers,omitempty"`
	// NoGRPCHeader leaves out "Content-Type: application/grpc" on the
	// streaming upload.
	NoGRPCHeader bool `json:"no_grpc_header,omitempty"`
	// XPaddingBytes is the length of the padding sent with every request.
	XPaddingBytes *XHTTPRange `json:"x_padding_bytes,omitempty"`
	// ScMaxEachPostBytes is the largest body of one upload request in
	// packet-up mode.
	ScMaxEachPostBytes *XHTTPRange `json:"sc_max_each_post_bytes,omitempty"`
	// ScMinPostsIntervalMs is the shortest time between two upload requests
	// in packet-up mode.
	ScMinPostsIntervalMs *XHTTPRange `json:"sc_min_posts_interval_ms,omitempty"`
	// The following say how the requests are made up; the server must be
	// set up the same way. Left out, they are Xray-core's defaults.
	//
	// UplinkHTTPMethod is the method of the upload requests (POST).
	UplinkHTTPMethod string `json:"uplink_http_method,omitempty"`
	// SessionPlacement and SeqPlacement are where the session id and the
	// packet number go: "path", "query", "header" or "cookie", under
	// SessionKey and SeqKey.
	SessionPlacement string `json:"session_placement,omitempty"`
	SessionKey       string `json:"session_key,omitempty"`
	SeqPlacement     string `json:"seq_placement,omitempty"`
	SeqKey           string `json:"seq_key,omitempty"`
	// SessionIDTable is the characters a session id is made of, or one of
	// Xray-core's names for such a set ("hex", "Base62", …), with
	// SessionIDLength. Without it the id is a UUID.
	SessionIDTable  string      `json:"session_id_table,omitempty"`
	SessionIDLength *XHTTPRange `json:"session_id_length,omitempty"`
	// UplinkDataPlacement is where a piece of upload goes in packet-up
	// mode: "body", or "header" or "cookie" in pieces of UplinkChunkSize
	// under UplinkDataKey.
	UplinkDataPlacement string      `json:"uplink_data_placement,omitempty"`
	UplinkDataKey       string      `json:"uplink_data_key,omitempty"`
	UplinkChunkSize     *XHTTPRange `json:"uplink_chunk_size,omitempty"`
	// XPaddingObfsMode puts the padding where XPaddingPlacement says
	// ("queryInHeader", "header", "query" or "cookie", under XPaddingKey and
	// in XPaddingHeader), made by XPaddingMethod ("repeat-x" or
	// "tokenish").
	XPaddingObfsMode  bool   `json:"x_padding_obfs_mode,omitempty"`
	XPaddingKey       string `json:"x_padding_key,omitempty"`
	XPaddingHeader    string `json:"x_padding_header,omitempty"`
	XPaddingPlacement string `json:"x_padding_placement,omitempty"`
	XPaddingMethod    string `json:"x_padding_method,omitempty"`
	// Download is another server that the download of a connection comes
	// from (Xray-core's downloadSettings); the upload goes to the outbound's
	// own.
	Download *V2RayXHTTPDownloadOptions `json:"download,omitempty"`
	// Xmux says how far HTTP/2 connections are shared. Without it: up to
	// three connections, each for 600 to 900 requests and 1800 to 3000
	// seconds.
	Xmux        *V2RayXHTTPXmuxOptions `json:"xmux,omitempty"`
	IdleTimeout badoption.Duration     `json:"idle_timeout,omitempty"`
	PingTimeout badoption.Duration     `json:"ping_timeout,omitempty"`
}

// V2RayXHTTPDownloadOptions is where the download comes from. Host and path
// are those of the upload when left out.
type V2RayXHTTPDownloadOptions struct {
	ServerOptions
	OutboundTLSOptionsContainer
	Host string                 `json:"host,omitempty"`
	Path string                 `json:"path,omitempty"`
	Xmux *V2RayXHTTPXmuxOptions `json:"xmux,omitempty"`
}

// V2RayXHTTPXmuxOptions follows Xray-core's XMUX. A value left out is no
// limit.
type V2RayXHTTPXmuxOptions struct {
	MaxConcurrency   *XHTTPRange `json:"max_concurrency,omitempty"`
	MaxConnections   *XHTTPRange `json:"max_connections,omitempty"`
	CMaxReuseTimes   *XHTTPRange `json:"c_max_reuse_times,omitempty"`
	HMaxRequestTimes *XHTTPRange `json:"h_max_request_times,omitempty"`
	HMaxReusableSecs *XHTTPRange `json:"h_max_reusable_secs,omitempty"`
}

// XHTTPRange is a number, or a range written as "from-to" from which a value
// is drawn each time.
type XHTTPRange struct {
	From int32
	To   int32
}

func (r XHTTPRange) DescribeSchema(builder schema.Builder) (*schema.Node, error) {
	return schema.AnyOf(schema.IntegerNode(), schema.StringNode()), nil
}

func (r XHTTPRange) MarshalJSON() ([]byte, error) {
	if r.From == r.To {
		return json.Marshal(r.From)
	}
	return json.Marshal(strconv.Itoa(int(r.From)) + "-" + strconv.Itoa(int(r.To)))
}

func (r *XHTTPRange) UnmarshalJSON(content []byte) error {
	var number int32
	err := json.Unmarshal(content, &number)
	if err == nil {
		if number < 0 {
			return E.New("invalid range: ", number)
		}
		r.From, r.To = number, number
		return nil
	}
	var text string
	err = json.Unmarshal(content, &text)
	if err != nil {
		return E.New("invalid range: ", string(content))
	}
	from, to, isRange := strings.Cut(strings.TrimSpace(text), "-")
	if !isRange {
		to = from
	}
	fromValue, err := strconv.ParseInt(strings.TrimSpace(from), 10, 32)
	if err != nil {
		return E.New("invalid range: ", text)
	}
	toValue, err := strconv.ParseInt(strings.TrimSpace(to), 10, 32)
	if err != nil {
		return E.New("invalid range: ", text)
	}
	if fromValue < 0 || toValue < fromValue {
		return E.New("invalid range: ", text)
	}
	r.From, r.To = int32(fromValue), int32(toValue)
	return nil
}
