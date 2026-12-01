package fakes

import (
	"encoding/json"
	"net/http"
)

// amHandler serves static alerts and silences: one alert per correlation key
// the inventory joins on (compose_project, instance URL, container name, and
// host only), one of them silenced. The shop-web alert's summary is hostile
// markup, which every page must show as text.
func amHandler() http.Handler {
	mux := http.NewServeMux()
	for path, file := range map[string]string{"GET /api/v2/alerts": "testdata/alerts.json", "GET /api/v2/silences": "testdata/silences.json"} {
		b, err := testdata.ReadFile(file)
		if err != nil || !json.Valid(b) {
			panic("fakes: bad embedded " + file)
		}
		mux.HandleFunc(path, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write(b)
		})
	}
	return mux
}
