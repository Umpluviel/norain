package app

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"norain.local/norain/internal/identity"
)

const appProxyFile = "app-proxy.key"

var appSecret = regexp.MustCompile(`^[A-Z2-7]{26,255}$`)

// ValidateAppProxy is a read-only upgrade check. Availability of the saved
// member and its current authorization are checked when restoring and dialing.
func ValidateAppProxy(dir string) error {
	_, err := readAppConfig(dir)
	return err
}

func readAppConfig(dir string) (appConfig, error) {
	path := filepath.Join(dir, appProxyFile)
	i, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return appConfig{}, nil
	}
	invalid := errors.New("app-proxy.key 无效，已禁止启动应用代理，请核对配置或撤销原应用凭据")
	if e != nil || !i.Mode().IsRegular() || i.Size() > 8192 {
		return appConfig{}, invalid
	}
	raw, e := identity.ReadFile(path)
	if e != nil {
		return appConfig{}, invalid
	}
	var c appConfig
	// Do not silently lose fields on a subsequent startup setting change.
	v := jsontext.Value(raw)
	sort := jsontext.ReorderRawObjects(true)
	if v.Format(sort) != nil || json.Unmarshal(v, &c) != nil {
		return appConfig{}, invalid
	}
	encoded, err := json.Marshal(c)
	x := jsontext.Value(encoded)
	if err != nil || x.Format(sort) != nil || !bytes.Equal(x, v) {
		return appConfig{}, invalid
	}
	for _, id := range []string{c.ExitID, c.Device, c.Owner} {
		if _, err = hex.DecodeString(id); err != nil || len(id) != 64 || strings.ToLower(id) != id {
			return appConfig{}, invalid
		}
	}
	if c.Exit == "" || len(c.Exit) > 32 || c.Device == c.ExitID || c.Port == 0 || !appSecret.MatchString(c.Local.User) || !appSecret.MatchString(c.Local.Password) {
		return appConfig{}, invalid
	}
	return c, nil
}

func (a *Runtime) restoreAppProxy() {
	p := &a.appProxy
	c, err := readAppConfig(a.dir)
	p.cfg, p.err = c, err
	if err != nil || c.Device == "" {
		return
	}
	if !c.matches(a) {
		p.err = errors.New("网络身份或出口入网记录已变更，请重新选择出口")
		return
	}
	if !c.Startup {
		return
	}
	ln, err := a.appListener(c.Port)
	if err != nil {
		p.err = err
		return
	}
	a.serveAppProxy(ln, c)
}
