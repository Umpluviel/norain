package platform

import (
	"os"
	"strings"
)

const (
	markerBegin = "# >>> norain path >>>"
	markerEnd   = "# <<< norain path <<<"
)

type shellProfileStore struct {
	pathsFunc func() ([]string, error)
	envPath   func() string
}

func (shellProfileStore) Backend() string { return "linux-shell-profile" }

func extractMarkerDirs(content string) []string {
	s := strings.Index(content, markerBegin)
	if s < 0 {
		return nil
	}
	e := strings.Index(content[s:], markerEnd)
	if e < 0 {
		return nil
	}
	block := content[s+len(markerBegin) : s+e]
	var dirs []string
	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "export PATH=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "export PATH="))
		val = strings.Trim(val, `"'`)
		val = strings.TrimSuffix(val, ":$PATH")
		val = strings.TrimSuffix(val, ":${PATH}")
		val = strings.TrimPrefix(val, "$PATH:")
		val = strings.TrimPrefix(val, "${PATH}:")
		val = strings.TrimSpace(val)
		if val != "" && val != "$PATH" && val != "${PATH}" {
			dirs = append(dirs, val)
		}
	}
	return dirs
}

func stripMarkerBlock(content string) string {
	for {
		s := strings.Index(content, markerBegin)
		if s < 0 {
			return content
		}
		e := strings.Index(content[s:], markerEnd)
		if e < 0 {
			return content
		}
		endIdx := s + e + len(markerEnd)
		if endIdx < len(content) && content[endIdx] == '\n' {
			endIdx++
		}
		content = content[:s] + content[endIdx:]
	}
}

func containsNormalizedDir(dirs []string, target string) bool {
	want := normalizeDir(target)
	for _, d := range dirs {
		if normalizeDir(d) == want {
			return true
		}
	}
	return false
}

func (s shellProfileStore) GetPath() (string, error) {
	base := ""
	if s.envPath != nil {
		base = s.envPath()
	}
	paths, err := s.pathsFunc()
	if err != nil {
		return "", err
	}
	combined := base
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		for _, dir := range extractMarkerDirs(string(b)) {
			combined, _ = addToPathString(combined, dir)
		}
	}
	return combined, nil
}

func (s shellProfileStore) SetPath(value string) error {
	paths, err := s.pathsFunc()
	if err != nil {
		return err
	}
	base := ""
	if s.envPath != nil {
		base = s.envPath()
	}

	existingByPath := make(map[string]string, len(paths))
	var existingMarkerDirs []string
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		content := string(b)
		existingByPath[p] = content
		for _, d := range extractMarkerDirs(content) {
			if !containsNormalizedDir(existingMarkerDirs, d) {
				existingMarkerDirs = append(existingMarkerDirs, d)
			}
		}
	}

	var markerDirs []string
	for _, entry := range splitPathList(value) {
		if !pathContains(base, entry) || containsNormalizedDir(existingMarkerDirs, entry) {
			if !containsNormalizedDir(markerDirs, entry) {
				markerDirs = append(markerDirs, entry)
			}
		}
	}

	var extra string
	if len(markerDirs) > 0 {
		var b strings.Builder
		b.WriteString(markerBegin + "\n")
		for _, d := range markerDirs {
			b.WriteString("export PATH=\"" + d + ":$PATH\"\n")
		}
		b.WriteString(markerEnd + "\n")
		extra = b.String()
	}

	for _, p := range paths {
		cleaned := stripMarkerBlock(existingByPath[p])
		trimmed := strings.TrimRight(cleaned, "\n")
		var out string
		if extra != "" {
			if trimmed != "" {
				out = trimmed + "\n" + extra
			} else {
				out = extra
			}
		} else {
			out = trimmed
		}
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		if err := os.WriteFile(p, []byte(out), 0644); err != nil {
			return err
		}
	}
	return nil
}
