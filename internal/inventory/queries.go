package inventory

import (
	"errors"
	"regexp"
)

// Every PromQL the inventory sends is built here, from fixed templates. Label
// values, if a template ever takes one, must go through httpx.QuoteLabel. The
// metric-name prefix cannot be quoted, so it is validated instead.

// The ZFS textfile series, without the configured prefix.
const (
	metricDatasetUsed = "zfs_dataset_used_bytes"
)

// prefixRe is the charset config accepts for LOOKOUT_ZFS_METRICS_PREFIX,
// widened to what a PromQL metric name may start with.
var prefixRe = regexp.MustCompile(`^(?:[a-zA-Z_:][a-zA-Z0-9_:]*)?$`)

// ValidMetricPrefix reports whether p is an acceptable ZFS metrics prefix. The
// readings package re-checks its prefix with it.
func ValidMetricPrefix(p string) bool { return prefixRe.MatchString(p) }

var errBadPrefix = errors.New("inventory: invalid ZFS metrics prefix")

// datasetUsedQuery selects every current dataset-usage series. The appdata
// suffix filter runs client-side: one query per build, whatever the number of
// stacks or mounts.
func datasetUsedQuery(prefix string) (string, error) {
	if !ValidMetricPrefix(prefix) {
		return "", errBadPrefix
	}
	return prefix + metricDatasetUsed, nil
}
