package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestSourcesDefaults(t *testing.T) {
	c, err := Load(env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	want := Sources{DockerHost: "unix:///var/run/docker.sock"}
	if !reflect.DeepEqual(c.Sources, want) {
		t.Fatalf("got %+v, want %+v", c.Sources, want)
	}
}

func TestSourceURLs(t *testing.T) {
	for _, name := range []string{"PROMETHEUS", "LOKI", "ALERTMANAGER", "GRAFANA"} {
		key := "LOOKOUT_" + name + "_URL"
		t.Run(name, func(t *testing.T) {
			err := loadErr(t, validEnv(key, "ftp://x"), key)
			if err == nil {
				t.Fatal("ftp accepted")
			}
			err = loadErr(t, validEnv(key, "https://u:hunter2@x.example.com"), key+" must not contain credentials")
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("value echoed: %v", err)
			}
			loadErr(t, validEnv(key, "not a url"), key)
			c, err := Load(env(validEnv(key, "http://prom.example.com:9090/")))
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{"PROMETHEUS": c.Sources.Prometheus, "LOKI": c.Sources.Loki,
				"ALERTMANAGER": c.Sources.Alertmanager, "GRAFANA": c.Sources.Grafana}[name]
			if got != "http://prom.example.com:9090" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestDockerHost(t *testing.T) {
	for _, ok := range []string{"unix:///run/x.sock", "tcp://proxy:2375"} {
		c, err := Load(env(validEnv("LOOKOUT_DOCKER_HOST", ok)))
		if err != nil || c.Sources.DockerHost != ok {
			t.Fatalf("%s: %v %q", ok, err, c.Sources.DockerHost)
		}
	}
	for _, bad := range []string{"http://x", "unix://", "tcp://", "tcp://u:p@proxy:2375", "/var/run/docker.sock",
		"unix:///run/x.sock?a=b", "unix:///run/x.sock#f", "tcp://h:1#frag", "tcp://h:1?x=y"} {
		err := loadErr(t, validEnv("LOOKOUT_DOCKER_HOST", bad), "LOOKOUT_DOCKER_HOST")
		if strings.Contains(err.Error(), "u:p") {
			t.Fatalf("value echoed: %v", err)
		}
	}
}

func TestSourcePathsAndSuffixes(t *testing.T) {
	c, err := Load(env(validEnv(
		"LOOKOUT_MANIFEST_DIR", "/etc/manifests",
		"LOOKOUT_CADDYFILE", "/etc/Caddyfile",
		"LOOKOUT_LAN_ONLY_SUFFIXES", ".Lan.Example.com, home.example.com ,",
	)))
	if err != nil {
		t.Fatal(err)
	}
	s := c.Sources
	if s.ManifestDir != "/etc/manifests" || s.Caddyfile != "/etc/Caddyfile" {
		t.Fatalf("%+v", s)
	}
	if want := []string{"lan.example.com", "home.example.com"}; !reflect.DeepEqual(s.LANOnlySuffixes, want) {
		t.Fatalf("got %v", s.LANOnlySuffixes)
	}
}

func TestZFSMetricsPrefix(t *testing.T) {
	c, err := Load(env(validEnv("LOOKOUT_ZFS_METRICS_PREFIX", "node_textfile_:")))
	if err != nil || c.Sources.ZFSMetricsPrefix != "node_textfile_:" {
		t.Fatalf("%v %q", err, c.Sources.ZFSMetricsPrefix)
	}
	for _, bad := range []string{"Node_", "a-b", `a"b`, "a b", "x{}"} {
		err := loadErr(t, validEnv("LOOKOUT_ZFS_METRICS_PREFIX", bad), "LOOKOUT_ZFS_METRICS_PREFIX")
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("value echoed: %v", err)
		}
	}
}
