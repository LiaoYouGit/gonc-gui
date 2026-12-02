//go:build !windows

package main

// Non-Windows builds have no notification-area tray yet; the hooks exist so
// app.go compiles unchanged. Closing the window keeps the previous behavior.

type trayHooks struct {
	tooltip    func() string
	menuLabels func() (open, quit string)
	onShow     func()
	onQuit     func()
}

func startTray(trayHooks) {}

func stopTray() {}

func trayNotify(string, string) {}
