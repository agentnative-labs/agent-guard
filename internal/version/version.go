// Package version holds the build version; release builds set it with -ldflags -X.
package version

// Version is the release version, or Dev for a local build.
var Version = Dev

const Dev = "dev"
