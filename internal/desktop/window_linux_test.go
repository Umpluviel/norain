package desktop

import (
	"strings"
	"testing"
)

func TestDesktopHeadless(t *testing.T) {
	t.Setenv("DISPLAY", "")
	if e := Run(t.TempDir(), ""); e == nil || !strings.Contains(e.Error(), "X11") {
		t.Fatalf("missing headless diagnostic: %v", e)
	}
}
