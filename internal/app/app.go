// Package app holds the names the program is known by, so that renaming it
// means changing this file (and the module path) rather than hunting for
// string literals.
package app

const (
	// Name is the binary name and the directory name used for the config
	// file and the socket.
	Name = "ets-iron"

	// Repo is the GitHub repository the program is released from.
	Repo = "disintegrator/" + Name

	// SystemdUnit is the name of the systemd user unit on Linux.
	SystemdUnit = Name + ".service"

	// LaunchdLabel is the label of the launchd agent on macOS.
	LaunchdLabel = "io.github.disintegrator." + Name

	// LogFile is the name of the log file the launchd agent writes to,
	// under ~/Library/Logs.
	LogFile = Name + ".log"
)

// URL is the project's home page.
const URL = "https://github.com/" + Repo
