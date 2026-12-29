package proxy

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

func FinishRecovery() error {
	_, err := dnsCommand("Clear-DnsClientCache")
	k, e := openSettings()
	if e != nil {
		return errors.Join(err, e)
	}
	defer k.close()
	cur, e := k.read()
	if cur.token != "" {
		e = errors.Join(e, errors.New("仍有手动代理标记，缺少可信恢复记录，请核对原配置目录和 Windows 代理设置"))
	}
	return errors.Join(err, e)
}

// Losing the original lease loses proof that an orphan belongs to this
// profile. Ordinary recovery asks for each identifier. Global recovery first stops all cores.
func OrphanDNS(confirm func(string, string) bool) error {
	raw, err := dnsCommand(`
 [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
 $rules=@(Get-DnsClientNrptRule | Where-Object { $_.DisplayName -clike 'norain3:*' -and $_.Namespace -contains '.' } | ForEach-Object {
 [pscustomobject]@{RuleID=$_.Name; Interface=$_.DisplayName.Substring(8); DNS=($_.NameServers -join ',');Owner=$_.Comment}
 })
 ConvertTo-Json -InputObject $rules -Compress`)
	if err != nil {
		return err
	}
	var rules []dnsLease
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &rules) != nil {
		return errors.New("无法读取 Windows DNS 策略")
	}
	var problems []error
	for _, r := range rules {
		owner, ok := strings.CutPrefix(r.Owner, "Norain3-DNS:")
		r.Owner = owner
		_, e := hex.DecodeString(owner)
		if !ok || e != nil || !r.valid() || r.RuleID == "" {
			problems = append(problems, errors.New("存在标记异常的同名 DNS 规则，已保留"))
			continue
		}
		label := fmt.Sprintf("norain3:%s  →  %s  %s", r.Interface, r.DNS, r.RuleID)
		if !confirm(r.RuleID, label) {
			problems = append(problems, fmt.Errorf("保留待确认规则 %s", label))
			continue
		}
		_, e = dnsCommand(r.script(false))
		problems = append(problems, e)
	}
	return errors.Join(problems...)
}
