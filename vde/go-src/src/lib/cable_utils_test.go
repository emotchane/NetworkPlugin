package katnplib

import (
	"strings"
	"testing"
)

// The interfaces of a cable need the privileges of the plugin: only what does not is tested here.
func TestCableWithoutInterfaces(t *testing.T) {
	cable, err := CreateCable("0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	defer DeleteCable(cable)

	end, err := JoinCable(cable, "no-such-tap", "/no/such/namespace")
	if err == nil || end != NoCableEnd {
		t.Errorf("JoinCable of a missing interface = %d, %v; expected an error", end, err)
	} else if !strings.Contains(err.Error(), "no-such-tap") {
		t.Errorf("JoinCable does not name the interface: %v", err)
	}

	// An endpoint whose join was refused leaves without any effect
	LeaveCable(cable, NoCableEnd)
}
