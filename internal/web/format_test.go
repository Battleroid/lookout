package web

import (
	"bytes"
	"html/template"
	"math"
	"testing"

	"github.com/Battleroid/lookout/internal/readings"
)

func TestFormat(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	last := readings.Series{Points: []float64{math.NaN(), 0.5, 0.25}}
	for _, tc := range []struct {
		name, got, want string
	}{
		{"bytes GiB", formatBytes(1610612736.0), "1.5 GiB"},
		{"bytes small", formatBytes(512.0), "512 B"},
		{"bytes zero", formatBytes(0.0), "0 B"},
		{"bytes pointer", formatBytes(f(2048)), "2.0 KiB"},
		{"bytes int64", formatBytes(int64(1048576)), "1.0 MiB"},
		{"bytes rollover", formatBytes(1048575.9), "1.0 MiB"},
		{"bytes rollover B", formatBytes(1023.8), "1.0 KiB"},
		{"bytes no rollover", formatBytes(1048000.0), "1023.4 KiB"},
		{"bytes negative zero", formatBytes(-0.4), "0 B"},
		{"bytes negative", formatBytes(-2048.0), "-2.0 KiB"},
		{"bytes top unit", formatBytes(math.Pow(1024, 7)), "1024.0 EiB"},
		{"pct", formatPct(0.4219), "42%"},
		{"pct series", formatPct(last), "25%"},
		{"cores", formatCores(0.25), "0.25 cores"},
		{"cores one", formatCores(1.0), "1 core"},
		{"cores near one", formatCores(1.004), "1 core"},
		{"cores whole", formatCores(2.0), "2 cores"},
		{"num tiny", formatNum(0.1234), "0.123"},
		{"num", formatNum(12.345), "12.3"},
		{"num hundreds", formatNum(123.4), "123"},
		{"num thousands", formatNum(1234.0), "1230"},
		{"num zero", formatNum(0.0), "0"},
		{"nil", formatBytes((*float64)(nil)), "—"},
		{"untyped nil", formatPct(nil), "—"},
		{"NaN", formatPct(math.NaN()), "—"},
		{"+Inf", formatCores(math.Inf(1)), "—"},
		{"-Inf", formatNum(math.Inf(-1)), "—"},
		{"empty series", formatNum(readings.Series{}), "—"},
		{"all NaN series", formatNum(readings.Series{Points: []float64{math.NaN()}}), "—"},
		{"string", formatBytes("12"), "—"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

// The funcs are callable from templates with constant sizes and the
// Series a page holds, and a missing reading never fails the render.
func TestSparkFuncsInTemplate(t *testing.T) {
	rd := &Renderer{}
	tpl := template.Must(template.New("t").Funcs(rd.funcs()).Parse(
		`{{spark .S 64 20}}|{{sparkArea .S 64 20}}|{{spark .Missing 64 20}}|{{bytes .Missing}}|{{num .S}}`))
	var b bytes.Buffer
	err := tpl.Execute(&b, map[string]any{"S": readings.Series{Points: []float64{0, 1}}, "Missing": nil})
	if err != nil {
		t.Fatal(err)
	}
	want := "M0.0 20.0 L64.0 0.0|M0.0 20.0 L64.0 0.0 L64.0 20.0 L0.0 20.0 Z||—|1"
	if b.String() != want {
		t.Errorf("%q, want %q", b.String(), want)
	}
}
