package doctor

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
)

// doctor --fix asked the service moments after another repair: it says
// that, not "couldn't check WebView2 ... the details say why".
func TestServiceLineSaysWhenTheRepairWaits(t *testing.T) {
	limited := serviceLine(appsec.RepairResult{Limited: true, Kind: appsec.KindOther, Error: "ABA was asked to do this moments ago. Wait a minute and try again."})
	if limited != webView2Limited || strings.Contains(limited, "couldn't check") || strings.Contains(limited, "could not") {
		t.Errorf("limited: %q", limited)
	}
	if ok := serviceLine(appsec.RepairResult{OK: true, Changed: 1641}); !strings.HasPrefix(ok, "put the normal Windows permissions back") || !strings.Contains(ok, "1641") {
		t.Errorf("ok: %q", ok)
	}
	if bad := serviceLine(appsec.RepairResult{Kind: appsec.KindOther, Error: "denied"}); !strings.HasPrefix(bad, "could not put") || !strings.Contains(bad, "denied") {
		t.Errorf("failed: %q", bad)
	}
}
