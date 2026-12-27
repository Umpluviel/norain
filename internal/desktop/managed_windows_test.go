package desktop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func managedFixture(t *testing.T, now time.Time, expired bool) string {
	t.Helper()
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "VirtualClient"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "managed.json"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from, to := now.Add(-time.Hour), now.Add(180*24*time.Hour)
	if expired {
		from, to = now.Add(-181*24*time.Hour), now.Add(-24*time.Hour)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: from, NotAfter: to}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(base, "VirtualClient", "device.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	data := `{"status":"active","checked_at_utc":"` + now.Format(time.RFC3339) + `","firewall":{"source_cidr":"192.0.2.1/32"}}`
	data = "\xef\xbb\xbf" + data // Windows PowerShell 5 writes UTF-8 JSON with a BOM.
	if err = os.WriteFile(filepath.Join(base, "maintenance-status.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return base
}
func TestManagedStatusDoesNotEquateTaskWithConnection(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	base := managedFixture(t, now, false)
	p := managedProbe{Task: "Running", MaintenanceTask: "Ready", Adapter: true, Route: true}
	v := managedSummary(base, p, false, nil, now)
	if strings.Contains(v.State, "已连接") {
		t.Fatal("running task alone must not prove connectivity", v)
	}
	v = managedSummary(base, p, true, nil, now)
	if !strings.Contains(v.State, "已连接") || !strings.Contains(v.Certificate, "180 天") || !v.CanDisconnect || v.CanConnect {
		t.Fatal(v)
	}
	p.Paused = true
	v = managedSummary(base, p, true, nil, now)
	if !strings.Contains(v.State, "暂停") {
		t.Fatal(v)
	}
	v = managedSummary(base, p, true, errors.New("probe failed"), now)
	if v.CanConnect || v.CanDisconnect || !strings.Contains(v.State, "读取失败") {
		t.Fatal(v)
	}
}
func TestManagedExpiryPauseAndMaintenanceStaleness(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	base := managedFixture(t, now, false)
	p := managedProbe{Task: "Ready", MaintenanceTask: "Ready", Paused: true}
	v := managedSummary(base, p, false, nil, now)
	if !v.CanConnect || !strings.Contains(v.Maintenance, "正常") {
		t.Fatal(v)
	}
	v = managedSummary(base, p, false, nil, now.Add(13*time.Minute))
	if !strings.Contains(v.Maintenance, "过时") {
		t.Fatal(v)
	}
	if err := os.WriteFile(filepath.Join(base, "DISABLED"), []byte("disabled"), 0600); err != nil {
		t.Fatal(err)
	}
	v = managedSummary(base, p, false, nil, now)
	if v.CanConnect || v.CanDisconnect || v.State != "已手动停用" {
		t.Fatal(v)
	}
	expired := managedFixture(t, now, true)
	v = managedSummary(expired, p, false, nil, now)
	if v.CanConnect || !strings.Contains(v.Certificate, "已过期") {
		t.Fatal(v)
	}
	if err := os.WriteFile(filepath.Join(expired, "VirtualClient", "device.crt"), []byte("bad certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if managedSummary(expired, p, false, nil, now).CanConnect {
		t.Fatal("invalid certificate enabled connect")
	}
}
func TestManagedPanelIsIndependentOfProxy(t *testing.T) {
	err := native(initial(t.TempDir(), ""), func(ui *widgets) {
		defer ui.w.close()
		ui.changePage("network")
		if ui.inputs["systemProxy"].text() == "" {
			t.Fatal("missing existing proxy checkbox")
		}
		ui.showManaged(managedView{State: "已暂停连接", Certificate: "剩余 180 天", Maintenance: "正常", CanConnect: true})
		if ui.managedState.text() != "已暂停连接" || ui.actions["virtualConnect"] == nil || ui.actions["virtualDisconnect"] == nil {
			t.Fatal("managed panel missing")
		}
		ui.changePage("home")
		if ui.page != "home" {
			t.Fatal("page navigation failed")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}
