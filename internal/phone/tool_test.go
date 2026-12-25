//go:build linux

package phone

import (
	"slices"
	"strings"
	"testing"
)

func TestTool(t *testing.T) {
	const link = "vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@server.example:443?security=tls#Tokyo"
	a := reply(&Question{Op: "check", Text: " " + link + "\n"})
	if a.Error != "" || a.Name != "Tokyo" || a.Kind != "VLESS" || a.Server != "server.example:443" || a.Mode != "full" {
		t.Fatalf("%+v", a)
	}
	b := reply(&Question{Op: "edit", Text: a.Text, Mode: "include", Apps: []string{"com.game", "org.tv.*"}})
	if b.Error != "" || b.Mode != "include" || !slices.Equal(b.Apps, []string{"com.game", "org.tv.*"}) {
		t.Fatalf("%+v", b)
	}
	if c := reply(&Question{Op: "edit", Text: b.Text, Mode: "full"}); c.Error != "" || c.Mode != "full" || len(c.Apps) != 0 {
		t.Fatalf("%+v", c)
	}
	if c := reply(&Question{Op: "check", Text: "[Interface]\nMTU = x\n"}); !strings.HasPrefix(c.Error, "line 2: ") {
		t.Errorf("%+v", c)
	}
	if c := reply(&Question{Op: "new"}); !strings.Contains(c.Text, "PrivateKey = ") {
		t.Errorf("%+v", c)
	}
}
