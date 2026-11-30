package multiwan

import (
	"errors"
	"testing"
)

func TestMissingDevice(t *testing.T) {
	for text, want := range map[string]bool{
		`ip -4 route show default dev ppp-w: exit status 1: Cannot find device "ppp-w"`: true,
		`exit status 1: Device "ppp-w" does not exist.`:                                 true,
		`exit status 2: Error: ipv4: FIB table does not exist.`:                         false,
		`exit status 2: RTNETLINK answers: Operation not permitted`:                     false,
	} {
		if got := missingDevice(errors.New(text)); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
	if missingDevice(nil) {
		t.Error("nil error is a missing device")
	}
}
