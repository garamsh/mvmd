package hostapi

// Gateway is what a Machine gives the host's egress gateway, fixed at its create or resume as its
// network policy is (naru ADR 0081): the id the gateway records its requests under (the Machine
// API's id of the Machine), the destination hosts it may reach through the gateway, and the
// placeholders it binds to its caller's secrets. Absent, the Machine reaches only the gateway, which
// forwards nothing for it.
type Gateway struct {
	ID       string           `json:"id"`
	Hosts    []string         `json:"hosts,omitempty"`
	Bindings []GatewayBinding `json:"bindings,omitempty"`
}

// GatewayBinding binds a placeholder, a string the Machine sends, to a secret: the caller that owns
// it and its name among that caller's secrets.
type GatewayBinding struct {
	Placeholder string `json:"placeholder"`
	Caller      string `json:"caller"`
	Secret      string `json:"secret"`
}

// CodeGatewayRefused is the Code of the 409 to a create or a resume whose gateway the host's egress
// gateway refuses, or names a secret the host has not been given; the message says which.
const CodeGatewayRefused = "gateway-refused"

// EgressStatus is the health of the host's egress gateway as GET /v1/host reports it: whether it
// answered its last health check holding the table hostd set.
type EgressStatus struct {
	Healthy bool `json:"healthy"`
}
