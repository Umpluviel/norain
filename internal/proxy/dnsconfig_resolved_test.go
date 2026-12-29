package proxy

import (
	"errors"
	"net"
	"testing"
)

func TestResolvedPerLinkOwnership(t *testing.T) {
	for _, test := range []string{"clean", "existing", "changed", "renamed", "interrupted"} {
		t.Run(test, func(t *testing.T) {
			dev := net.Interface{Name: "nora", Index: 99}
			state := map[string]string{"dns": "", "domain": ""}
			link := "Link 99 (nora): "
			if test == "existing" {
				state["domain"] = "~home.arpa"
			}
			writes := 0
			mock := func(args ...string) (string, error) {
				if len(args) < 3 || args[0] != "resolvectl" || args[2] != "99" {
					t.Fatalf("bad operation %q", args)
				}
				field := args[1]
				if _, ok := state[field]; !ok {
					t.Fatalf("changed external settings %q", args)
				}
				if len(args) == 3 {
					return link + state[field], nil
				}
				writes++
				state[field] = args[3]
				if writes == 2 && test == "interrupted" {
					return "", errors.New("simulated timeout")
				}
				return "", nil
			}
			undo, err := configureResolved(dev, "198.18.0.53", mock)
			switch test {
			case "existing":
				if err == nil || writes != 0 {
					t.Fatal("overwrote existing domain")
				}
				return
			case "interrupted":
				if err == nil || state["dns"] != "" || state["domain"] != "" {
					t.Fatal("incomplete cleanup")
				}
				return
			}
			if err != nil || undo == nil || state["dns"] != "198.18.0.53" || state["domain"] != "~." {
				t.Fatalf("setup %v", err)
			}
			if test == "changed" {
				state["dns"] = "192.0.2.1"
			}
			if test == "renamed" {
				link = "Link 99 (foreign): "
				if undo() == nil || writes != 2 {
					t.Fatal("changed a replacement interface")
				}
				return
			}
			if err := undo(); err != nil {
				t.Fatal(err)
			}
			if err := undo(); err != nil {
				t.Fatal(err)
			}
			if state["domain"] != "" || test == "changed" && state["dns"] != "192.0.2.1" || test == "clean" && state["dns"] != "" {
				t.Fatal("unexpected cleanup", state)
			}
		})
	}
}
