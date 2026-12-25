package routing

import (
	"strings"
	"unicode/utf8"
)

// ImportDataset accepts an offline V2Fly-style domain/full list, a CIDR
// list, or the corresponding Clash classical rule records. Unrecognized
// records fail the whole update. Groups, URLs and recursive includes are
// intentionally unsupported.
func ImportDataset(label string, raw []byte) ([]string, error) {
	kind, id, ok := strings.Cut(label, ":")
	if !ok || !device.MatchString(id) || (kind != "geoip" && kind != "geosite") || len(raw) > 65536 || !utf8.Valid(raw) {
		return nil, ErrTarget
	}
	var rows []string
	for _, line := range strings.Split(strings.TrimPrefix(string(raw), "\ufeff"), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, ",") {
			fields := strings.Split(line, ",")
			for i := range fields {
				fields[i] = strings.TrimSpace(fields[i])
			}
			if len(fields) != 2 && !(len(fields) == 3 && kind == "geoip" && fields[2] == "no-resolve") {
				return nil, ErrTarget
			}
			switch {
			case kind == "geoip" && fields[0] == "IP-CIDR" && !strings.Contains(fields[1], ":"):
				line = fields[1]
			case kind == "geoip" && fields[0] == "IP-CIDR6" && strings.Contains(fields[1], ":"):
				line = fields[1]
			case kind == "geosite" && fields[0] == "DOMAIN-SUFFIX":
				line = fields[1]
			case kind == "geosite" && fields[0] == "DOMAIN":
				line = "full:" + fields[1]
			default:
				return nil, ErrTarget
			}
		}
		if kind == "geosite" {
			line = strings.TrimPrefix(line, "domain:")
		}
		rows = append(rows, label+" "+line)
		if len(rows) > 256 {
			return nil, ErrTarget
		}
	}
	if len(rows) == 0 {
		return nil, ErrTarget
	}
	_, err := compileDatasets(rows)
	if err != nil {
		return nil, err
	}
	return rows, nil
}
