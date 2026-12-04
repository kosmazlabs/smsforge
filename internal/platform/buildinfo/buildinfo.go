// Package buildinfo exposes immutable release metadata injected with -ldflags.
package buildinfo

// These variables intentionally have safe development defaults. Release builds
// should set them with -X smsplatform/internal/platform/buildinfo.<Name>=<value>.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildTime = "unknown"
)

// Info is the non-sensitive build metadata exposed by health endpoints.
type Info struct {
	Service   string `json:"service"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

// Current returns normalized build metadata for service.
func Current(service string) Info {
	return Info{
		Service:   fallback(service, "unknown"),
		Version:   fallback(Version, "dev"),
		Commit:    fallback(Commit, "unknown"),
		BuildTime: fallback(BuildTime, "unknown"),
	}
}

func fallback(value, defaultValue string) string {
	if value == "" {
		return defaultValue
	}
	return value
}
