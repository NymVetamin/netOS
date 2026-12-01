//go:build !linux

package api

func captureSpaceLow(string) bool { return false }
