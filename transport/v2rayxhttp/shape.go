package v2rayxhttp

import (
	"encoding/base64"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/http2/hpack"
)

// Where a part of a request goes, in Xray-core's words.
const (
	placementPath          = "path"
	placementQuery         = "query"
	placementHeader        = "header"
	placementCookie        = "cookie"
	placementBody          = "body"
	placementQueryInHeader = "queryInHeader"

	paddingRepeatX  = "repeat-x"
	paddingTokenish = "tokenish"
)

// sessionIDTables are Xray-core's names for the characters of a session id.
var sessionIDTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Base62":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"HEX":      "0123456789ABCDEF",
	"alphabet": "abcdefghijklmnopqrstuvwxyz",
	"base36":   "0123456789abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"number":   "0123456789",
}

// requestShape is how the requests are made up: where the padding, the
// session id, the sequence number and the upload go. The server must be set
// up the same way; the defaults are Xray-core's.
type requestShape struct {
	headers http.Header
	padding option.XHTTPRange
	// without paddingObfs the padding is the query of a Referer header
	paddingObfs      bool
	paddingPlacement string
	paddingKey       string
	paddingHeader    string
	paddingMethod    string

	uplinkMethod      string
	sessionPlacement  string
	sessionKey        string
	sessionIDTable    string
	sessionIDLength   option.XHTTPRange
	sequencePlacement string
	sequenceKey       string
	dataPlacement     string
	dataKey           string
	dataChunkSize     option.XHTTPRange
}

func placement(name string, value string, fallback string, allowed ...string) (string, error) {
	if value == "" {
		return fallback, nil
	}
	for _, it := range allowed {
		if strings.EqualFold(value, it) {
			return it, nil
		}
	}
	return "", E.New("XHTTP: unknown ", name, ": ", value)
}

func newRequestShape(options option.V2RayXHTTPOptions, mode string) (requestShape, error) {
	shape := requestShape{
		headers:       requestHeaders(options.Headers.Build()),
		padding:       rangeOr(options.XPaddingBytes, 100, 1000),
		paddingObfs:   options.XPaddingObfsMode,
		paddingKey:    options.XPaddingKey,
		paddingHeader: options.XPaddingHeader,
		uplinkMethod:  strings.ToUpper(options.UplinkHTTPMethod),
		sessionKey:    options.SessionKey,
		sequenceKey:   options.SeqKey,
		dataKey:       options.UplinkDataKey,
	}
	var err error
	if shape.paddingKey == "" {
		shape.paddingKey = "x_padding"
	}
	if shape.paddingHeader == "" {
		shape.paddingHeader = "X-Padding"
	}
	shape.paddingPlacement, err = placement("x_padding_placement", options.XPaddingPlacement, placementQueryInHeader, placementCookie, placementHeader, placementQuery, placementQueryInHeader)
	if err != nil {
		return shape, err
	}
	shape.paddingMethod, err = placement("x_padding_method", options.XPaddingMethod, paddingRepeatX, paddingRepeatX, paddingTokenish)
	if err != nil {
		return shape, err
	}
	if shape.uplinkMethod == "" {
		shape.uplinkMethod = http.MethodPost
	}
	if shape.uplinkMethod == http.MethodGet && mode != ModePacketUp {
		return shape, E.New("XHTTP: uplink_http_method can be GET only in packet-up mode")
	}

	shape.sessionPlacement, err = placement("session_placement", options.SessionPlacement, placementPath, placementPath, placementCookie, placementHeader, placementQuery)
	if err != nil {
		return shape, err
	}
	shape.sequencePlacement, err = placement("seq_placement", options.SeqPlacement, placementPath, placementPath, placementCookie, placementHeader, placementQuery)
	if err != nil {
		return shape, err
	}
	defaultKey := func(key *string, where string, plain string, header string) {
		if *key != "" {
			return
		}
		switch where {
		case placementCookie, placementQuery:
			*key = plain
		case placementHeader:
			*key = header
		}
	}
	defaultKey(&shape.sessionKey, shape.sessionPlacement, "x_session", "X-Session")
	defaultKey(&shape.sequenceKey, shape.sequencePlacement, "x_seq", "X-Seq")

	shape.dataPlacement, err = placement("uplink_data_placement", options.UplinkDataPlacement, placementBody, placementBody, "auto", placementCookie, placementHeader)
	if err != nil {
		return shape, err
	}
	switch shape.dataPlacement {
	case "auto":
		shape.dataPlacement = placementBody
	case placementCookie, placementHeader:
		if mode != ModePacketUp {
			return shape, E.New("XHTTP: uplink_data_placement can be ", shape.dataPlacement, " only in packet-up mode")
		}
	}
	switch shape.dataPlacement {
	case placementCookie:
		defaultKey(&shape.dataKey, placementCookie, "x_data", "")
		shape.dataChunkSize = rangeOr(options.UplinkChunkSize, 2*1024, 3*1024)
	case placementHeader:
		defaultKey(&shape.dataKey, placementHeader, "", "X-Data")
		shape.dataChunkSize = rangeOr(options.UplinkChunkSize, 3*1000, 4*1000)
	}
	if shape.dataChunkSize.From < 64 && shape.dataPlacement != placementBody {
		shape.dataChunkSize.From = 64
		shape.dataChunkSize.To = max(64, shape.dataChunkSize.To)
	}

	if options.SessionIDTable != "" {
		shape.sessionIDTable = options.SessionIDTable
		if predefined, isName := sessionIDTables[options.SessionIDTable]; isName {
			shape.sessionIDTable = predefined
		}
		for index := 0; index < len(shape.sessionIDTable); index++ {
			if shape.sessionIDTable[index] >= 0x80 {
				return shape, E.New("XHTTP: session_id_table must be ASCII")
			}
		}
		if options.SessionIDLength == nil || options.SessionIDLength.From <= 0 {
			return shape, E.New("XHTTP: session_id_table needs session_id_length")
		}
		shape.sessionIDLength = *options.SessionIDLength
		// as Xray-core: enough different ids that two connections do not meet
		if float64(shape.sessionIDLength.From)*math.Log2(float64(len(shape.sessionIDTable))) < 31 {
			return shape, E.New("XHTTP: session_id_table or session_id_length is too small")
		}
	}
	return shape, nil
}

func (s *requestShape) dataInBody() bool {
	return s.dataPlacement == placementBody
}

// paddingValue makes padding of the given length. repeat-x is that many X;
// tokenish is random letters and digits that take about that many bytes once
// HTTP/2 compressed them.
func (s *requestShape) paddingValue(length int) string {
	if length <= 0 {
		return ""
	}
	if s.paddingObfs && s.paddingMethod == paddingTokenish {
		const charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
		count := max(1, int(math.Ceil(float64(length)/0.8)))
		value := make([]byte, count)
		for index := range value {
			value[index] = charset[pick(option.XHTTPRange{From: 0, To: int32(len(charset) - 1)})]
		}
		text := string(value)
		fill := byte('X')
		for range 150 {
			difference := int(hpack.HuffmanEncodeLength(text)) - length
			if difference >= -2 && difference <= 2 {
				break
			}
			if difference < 0 {
				text += string(fill)
				if fill == 'X' {
					fill = 'Z'
				} else {
					fill = 'X'
				}
			} else if len(text) > 1 {
				text = text[:len(text)-1]
			} else {
				break
			}
		}
		return text
	}
	return strings.Repeat("X", length)
}

func appendToPath(path string, value string) string {
	if strings.HasSuffix(path, "/") {
		return path + value
	}
	return path + "/" + value
}

func placeValue(request *http.Request, where string, key string, value string) {
	switch where {
	case placementPath:
		request.URL.Path = appendToPath(request.URL.Path, value)
	case placementQuery:
		query := request.URL.Query()
		query.Set(key, value)
		request.URL.RawQuery = query.Encode()
	case placementHeader:
		request.Header.Set(key, value)
	case placementCookie:
		request.AddCookie(&http.Cookie{Name: key, Value: value})
	}
}

// apply makes a request one of this shape, in the order Xray-core does it:
// the headers, the upload where it is not the body, the padding, then the
// session id and the sequence number.
func (s *requestShape) apply(request *http.Request, base *url.URL, sessionID string, sequence string, payload []byte) {
	request.Header = s.headers.Clone()
	if payload != nil && !s.dataInBody() {
		encoded := base64.RawURLEncoding.EncodeToString(payload)
		for index := 0; len(encoded) > 0; index++ {
			size := min(pick(s.dataChunkSize), len(encoded))
			chunk := encoded[:size]
			encoded = encoded[size:]
			if s.dataPlacement == placementHeader {
				request.Header.Set(s.dataKey+"-"+strconv.Itoa(index), chunk)
			} else {
				request.AddCookie(&http.Cookie{Name: s.dataKey + "_" + strconv.Itoa(index), Value: chunk})
			}
		}
	}

	value := s.paddingValue(pick(s.padding))
	where, key, header := placementQueryInHeader, "x_padding", "Referer"
	if s.paddingObfs {
		where, key, header = s.paddingPlacement, s.paddingKey, s.paddingHeader
	}
	switch where {
	case placementHeader:
		request.Header.Set(header, value)
	case placementQueryInHeader:
		// the address of the request itself, with the padding as its query
		carrier := *base
		carrier.RawQuery = key + "=" + value
		request.Header.Set(header, carrier.String())
	case placementCookie:
		if value != "" {
			request.AddCookie(&http.Cookie{Name: key, Value: value, Path: "/"})
		}
	case placementQuery:
		if value != "" {
			query := request.URL.Query()
			query.Set(key, value)
			request.URL.RawQuery = query.Encode()
		}
	}

	if sessionID != "" {
		placeValue(request, s.sessionPlacement, s.sessionKey, sessionID)
	}
	if sequence != "" {
		placeValue(request, s.sequencePlacement, s.sequenceKey, sequence)
	}
}
