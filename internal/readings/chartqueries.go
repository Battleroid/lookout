package readings

// Every PromQL the range charts send is a constant in this file, as in
// queries.go. Filtering by stack, container and host happens in Go, so each
// fetch query is unfiltered. Each fetch query has a Grafana format string for
// the same series, exported for the page layer; its one %s takes a quoted regexp matcher for name or host.
// TestChartQueriesConstant enforces both.

const (
	chartCPU       = `sum by (name) (rate(container_cpu_usage_seconds_total{job="cadvisor",name!=""}[5m]))`
	chartMem       = `sum by (name) (container_memory_working_set_bytes{job="cadvisor",name!=""})`
	chartNetRx     = `sum by (name) (rate(container_network_receive_bytes_total{job="cadvisor",name!=""}[5m]))`
	chartNetTx     = `sum by (name) (rate(container_network_transmit_bytes_total{job="cadvisor",name!=""}[5m]))`
	chartDiskRead  = `sum by (name) (rate(container_fs_reads_bytes_total{job="cadvisor",name!=""}[5m]))`
	chartDiskWrite = `sum by (name) (rate(container_fs_writes_bytes_total{job="cadvisor",name!=""}[5m]))`
	chartRequests  = `sum by (host) (rate(caddy_http_requests_total[5m]))`
	chartStatus    = `sum by (host, code) (rate(caddy_http_request_duration_seconds_count[5m]))`
)

const (
	GrafanaCPU       = `sum by (name) (rate(container_cpu_usage_seconds_total{job="cadvisor",name=~%s}[5m]))`
	GrafanaMem       = `sum by (name) (container_memory_working_set_bytes{job="cadvisor",name=~%s})`
	GrafanaNetRx     = `sum by (name) (rate(container_network_receive_bytes_total{job="cadvisor",name=~%s}[5m]))`
	GrafanaNetTx     = `sum by (name) (rate(container_network_transmit_bytes_total{job="cadvisor",name=~%s}[5m]))`
	GrafanaDiskRead  = `sum by (name) (rate(container_fs_reads_bytes_total{job="cadvisor",name=~%s}[5m]))`
	GrafanaDiskWrite = `sum by (name) (rate(container_fs_writes_bytes_total{job="cadvisor",name=~%s}[5m]))`
	GrafanaRequests  = `sum by (host) (rate(caddy_http_requests_total{host=~%s}[5m]))`
	GrafanaStatus    = `sum by (host, code) (rate(caddy_http_request_duration_seconds_count{host=~%s}[5m]))`
)
