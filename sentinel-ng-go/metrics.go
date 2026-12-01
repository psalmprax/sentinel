package main

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Gauges read at scrape time; alert rules live in infra/k8s/alerts.yaml.
func registerEdgeMetrics() {
	prometheus.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "sentinel_edge_outbox_backlog",
			Help: "Edge events waiting for NATS.",
		}, func() float64 { return float64(OutboxBacklog(DB)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "sentinel_edge_rescore_backlog",
			Help: "Payments the edge decided alone, waiting to be rescored by the core.",
		}, func() float64 { return float64(RescoreBacklog(DB)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "sentinel_edge_core_circuit_open",
			Help: "1 while the edge has stopped asking the core after repeated failures.",
		}, func() float64 {
			if core != nil && !core.available() {
				return 1
			}
			return 0
		}),
	)
}
