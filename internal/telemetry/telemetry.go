// Package telemetry mengekspos metrik Prometheus (PRD, Observabilitas).
//
// Requirement: FR-208 (ssh35_fallback_total), FR-608, NFR-07, NFR-01.
package telemetry

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics menampung semua metrik; satu instance per proses (atau per uji).
type Metrics struct {
	Reg         *prometheus.Registry
	Fallback    *prometheus.CounterVec   // ssh35_fallback_total{reason}
	Connections *prometheus.CounterVec   // ssh35_connections_total{protocol,path,result}
	Auth        *prometheus.CounterVec   // ssh35_auth_total{method,result}
	Policy      *prometheus.CounterVec   // ssh35_policy_denied_total{reason}
	Migrations  *prometheus.CounterVec   // ssh35_migrations_total{result}
	Resume      *prometheus.CounterVec   // ssh35_resume_total{result}
	Handshake   *prometheus.HistogramVec // ssh35_handshake_seconds{protocol,path,profile}
	CAIssued    *prometheus.CounterVec   // ssh35_ca_issued_total{result}
}

// New membuat Metrics dengan registry sendiri.
func New() *Metrics {
	m := &Metrics{Reg: prometheus.NewRegistry()}
	cv := func(name string, labels ...string) *prometheus.CounterVec {
		c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: name}, labels)
		m.Reg.MustRegister(c)
		return c
	}
	m.Fallback = cv("ssh35_fallback_total", "reason")
	m.Connections = cv("ssh35_connections_total", "protocol", "path", "result")
	m.Auth = cv("ssh35_auth_total", "method", "result")
	m.Policy = cv("ssh35_policy_denied_total", "reason")
	m.Migrations = cv("ssh35_migrations_total", "result")
	m.Resume = cv("ssh35_resume_total", "result")
	m.CAIssued = cv("ssh35_ca_issued_total", "result")
	m.Handshake = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "ssh35_handshake_seconds", Buckets: prometheus.ExponentialBuckets(0.001, 2, 14),
	}, []string{"protocol", "path", "profile"})
	m.Reg.MustRegister(m.Handshake)
	return m
}

// Handler adalah endpoint /metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Reg, promhttp.HandlerOpts{})
}
