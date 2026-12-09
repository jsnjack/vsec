package cmd

import "testing"

func TestRootWithoutCommandScans(t *testing.T) {
	if !root.Runnable() {
		t.Fatal("vsec without a command should scan the current directory")
	}
	if c, _, err := root.Find(nil); err != nil || c != root {
		t.Errorf("vsec: Find = %v, %v; want the root command", c.Name(), err)
	}
	if _, _, err := root.Find([]string{"scna"}); err == nil {
		t.Error("vsec scna: want an unknown command error, not a scan of scna")
	}
}
