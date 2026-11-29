package readings

import (
	"errors"
	"regexp"
)

// Every PromQL the readings layer sends is a constant in this file. The only
// interpolation is the ZFS metrics prefix, validated by newQueries and
// prepended to a constant metric name. TestQueriesAreConstants enforces it.

// Host queries, run as ranges except hostMemTotal.
const (
	hostCPU      = `1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m]))`
	hostMem      = `1 - sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes)`
	hostLoad     = `avg(node_load1)`
	hostMemTotal = `sum(node_memory_MemTotal_bytes)`
)

// ZFS series names, without the configured prefix.
const (
	metricPoolSize          = "zpool_size_bytes"
	metricPoolAllocated     = "zpool_allocated_bytes"
	metricPoolFree          = "zpool_free_bytes"
	metricPoolHealthy       = "zpool_healthy"
	metricPoolFragmentation = "zpool_fragmentation_ratio"
	metricPoolScrubEnd      = "zpool_last_scrub_end_timestamp_seconds"
	metricPoolScrubErrors   = "zpool_last_scrub_errors"
	metricDatasetUsed       = "zfs_dataset_used_bytes"
	metricDatasetAvailable  = "zfs_dataset_available_bytes"
	metricDatasetQuota      = "zfs_dataset_quota_bytes"
	metricDatasetSnapshot   = "zfs_newest_snapshot_timestamp_seconds"
)

const (
	smartStatus = `smartctl_device_smart_status`

	containerCPU      = `sum by (name) (rate(container_cpu_usage_seconds_total{job="cadvisor",name!=""}[5m]))`
	containerMem      = `sum by (name) (container_memory_working_set_bytes{job="cadvisor",name!=""})`
	containerRestarts = `sum by (name) (changes(container_start_time_seconds{job="cadvisor",name!=""}[24h]))`

	routeRequests = `sum by (host) (rate(caddy_http_requests_total[5m]))`
	routeProbes   = `probe_success`
)

// prefixRe is the charset config accepts for the ZFS metrics prefix, widened
// to what a PromQL metric name may start with. It mirrors the inventory's.
var prefixRe = regexp.MustCompile(`^(?:[a-zA-Z_:][a-zA-Z0-9_:]*)?$`)

var errBadPrefix = errors.New("readings: invalid ZFS metrics prefix")

// queries holds the prefixed ZFS queries.
type queries struct {
	poolSize, poolAllocated, poolFree, poolHealthy            string
	poolFragmentation, poolScrubEnd, poolScrubErrors          string
	datasetUsed, datasetAvailable, datasetQuota, datasetSnaps string
}

func newQueries(prefix string) (queries, error) {
	if !prefixRe.MatchString(prefix) {
		return queries{}, errBadPrefix
	}
	return queries{
		poolSize:          prefix + metricPoolSize,
		poolAllocated:     prefix + metricPoolAllocated,
		poolFree:          prefix + metricPoolFree,
		poolHealthy:       prefix + metricPoolHealthy,
		poolFragmentation: prefix + metricPoolFragmentation,
		poolScrubEnd:      prefix + metricPoolScrubEnd,
		poolScrubErrors:   prefix + metricPoolScrubErrors,
		datasetUsed:       prefix + metricDatasetUsed,
		datasetAvailable:  prefix + metricDatasetAvailable,
		datasetQuota:      prefix + metricDatasetQuota,
		datasetSnaps:      prefix + metricDatasetSnapshot,
	}, nil
}
