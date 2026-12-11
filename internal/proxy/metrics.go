package proxy

import "github.com/prometheus/client_golang/prometheus"

// Values of the "decision" label.
const (
	decisionAllow     = "allow"
	decisionDeny      = "deny"
	decisionWouldDeny = "would_deny"
	decisionReject    = "reject"
)

// Metrics are the counters the handler maintains.
type Metrics struct {
	requests       *prometheus.CounterVec
	upstreamErrors prometheus.Counter
}

// NewMetrics registers the handler's metrics with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "shared_gateway_proxy_requests_total",
			Help: "Requests by authorization decision. " +
				"would_deny is a request that log-only mode let through and enforce mode would refuse.",
		}, []string{"decision", "reason"}),
		upstreamErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "shared_gateway_proxy_upstream_errors_total",
			Help: "Requests that failed while being relayed to the upstream gateway.",
		}),
	}
	reg.MustRegister(m.requests, m.upstreamErrors)
	return m
}
