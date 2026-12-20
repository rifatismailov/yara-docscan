//go:build !windows

package main

// winUser — лише Windows (winuser_windows.go); на Маку / Linux (розробка) — порожньо.
func winUser(remote string, port int) string { return "" }

// connOwner — лише Windows; тут невідомо (вхід поза Windows неможливий, тести підставляють server.owner).
func connOwner(remote string, port int) (string, bool) { return "", false }
