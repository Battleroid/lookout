package docker

import "time"

// Everything in this file is the redacted shape that leaves the package. The
// raw Engine API structs live in redact.go and never escape it.

// Hidden replaces any value the package refuses to expose.
const Hidden = "[hidden]"

// Version is the daemon's version report.
type Version struct {
	Version       string
	APIVersion    string
	MinAPIVersion string
	OS            string
	Arch          string
}

// ContainerSummary is one row of the container list.
type ContainerSummary struct {
	ID      string
	Names   []string
	Image   string
	ImageID string
	State   string
	Status  string
	Project string
	Service string
	Labels  map[string]string
}

// Port is a container port and, when published, its host side.
type Port struct {
	Private int
	Public  int
	Type    string
	IP      string
}

// NetAttach is one network a container is attached to.
type NetAttach struct {
	Name    string
	ID      string
	IP      string
	Aliases []string
}

// Mount is one container mount.
type Mount struct {
	Type        string
	Source      string
	Destination string
	RW          bool
}

// Container is a redacted inspect result: env key names only, filtered label
// values and hidden command lines.
type Container struct {
	ID, Name, Image, ImageID, State, Health string
	RestartCount                            int
	ExitCode                                int  // State.ExitCode; 0 while running
	OOMKilled                               bool // State.OOMKilled
	StartedAt, CreatedAt                    time.Time
	Project, Service                        string
	DependsOn                               []string
	EnvKeys                                 []string
	Labels                                  map[string]string
	Cmd, Entrypoint, Healthcheck            string // Hidden or ""
	Ports                                   []Port
	Networks                                []NetAttach
	Mounts                                  []Mount
	MemLimit, NanoCPUs                      int64
}

// NetContainer is a container attached to a network.
type NetContainer struct {
	ID   string
	Name string
	IPv4 string
}

// Network is a docker network.
type Network struct {
	ID         string
	Name       string
	Driver     string
	Scope      string
	Internal   bool
	Labels     map[string]string
	Subnets    []string // IPAM subnets that parse as CIDR
	Containers []NetContainer
}

// Image is one image row.
type Image struct {
	ID       string
	RepoTags []string
	Created  time.Time
	Size     int64
	Labels   map[string]string
}
