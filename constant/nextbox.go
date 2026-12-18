package constant

// NextBoxVersion is the version of NextBox-core itself, set when it is built
// (nextbox/VERSION). Version stays the version of the sing-box source it is
// based on: the configuration follows that one.
var NextBoxVersion = "unknown"

// The outbounds sing-box does not have.
const (
	TypeMieru       = "mieru"
	TypeJuicity     = "juicity"
	TypeTrustTunnel = "trusttunnel"
)

// V2RayTransportTypeXHTTP is Xray-core's XHTTP (SplitHTTP) transport.
const V2RayTransportTypeXHTTP = "xhttp"
