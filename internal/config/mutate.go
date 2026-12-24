package config

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

func findField(key string) (Field, bool) {
	for _, f := range Schema {
		if f.Key == key {
			return f, true
		}
	}
	return Field{}, false
}

// MarshalTOML encodes Values into canonical grouped TOML tables.
func MarshalTOML(v Values) ([]byte, error) {
	grouped := map[string]map[string]any{}
	for _, f := range Schema {
		group, name, ok := strings.Cut(f.Key, ".")
		if !ok {
			continue
		}
		if grouped[group] == nil {
			grouped[group] = map[string]any{}
		}
		if val, exists := v[f.Key]; exists {
			grouped[group][name] = val
		} else {
			grouped[group][name] = f.Default
		}
	}
	return toml.Marshal(grouped)
}

// SaveTOML writes validated Values atomically to path.
func SaveTOML(path string, v Values) error {
	b, err := MarshalTOML(v)
	if err != nil {
		return err
	}
	if _, err := Parse(b); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".norain-cfg-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func parseFieldValue(f Field, raw string) (any, error) {
	switch f.Default.(type) {
	case bool:
		b, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return nil, Invalid{Field: f.Key, Reason: "需要布尔值 true 或 false"}
		}
		return b, nil
	case int64:
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return nil, Invalid{Field: f.Key, Reason: "需要整数"}
		}
		return n, nil
	case string:
		return raw, nil
	case []string:
		s := strings.TrimSpace(raw)
		if s == "" || s == "[]" {
			return []string{}, nil
		}
		parts := strings.Split(s, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		return out, nil
	default:
		return nil, errors.New("UNSUPPORTED")
	}
}

// SetMany applies one or more key=value updates atomically and validates all cross-field constraints.
func SetMany(cur Values, updates map[string]string) (Values, []string, error) {
	if len(updates) == 0 {
		return nil, nil, errors.New("INVALID_ARGUMENT")
	}
	next := Values{}
	for _, f := range Schema {
		if val, ok := cur[f.Key]; ok {
			if sl, isSlice := val.([]string); isSlice {
				next[f.Key] = slices.Clone(sl)
			} else {
				next[f.Key] = val
			}
		} else {
			next[f.Key] = f.Default
		}
	}
	for _, key := range slices.Sorted(maps.Keys(updates)) {
		f, ok := findField(key)
		if !ok {
			return nil, nil, Invalid{Field: key, Reason: "未知配置字段"}
		}
		parsed, err := parseFieldValue(f, updates[key])
		if err != nil {
			return nil, nil, err
		}
		next[key] = parsed
	}
	b, err := MarshalTOML(next)
	if err != nil {
		return nil, nil, err
	}
	validated, err := Parse(b)
	if err != nil {
		return nil, nil, err
	}
	return validated, validated.Diff(cur), nil
}

// Unset resets one or more keys back to Schema defaults and re-validates.
func Unset(cur Values, keys ...string) (Values, []string, error) {
	if len(keys) == 0 {
		return nil, nil, errors.New("INVALID_ARGUMENT")
	}
	next := Values{}
	for _, f := range Schema {
		if val, ok := cur[f.Key]; ok {
			if sl, isSlice := val.([]string); isSlice {
				next[f.Key] = slices.Clone(sl)
			} else {
				next[f.Key] = val
			}
		} else {
			next[f.Key] = f.Default
		}
	}
	for _, key := range keys {
		f, ok := findField(key)
		if !ok {
			return nil, nil, Invalid{Field: key, Reason: "未知配置字段"}
		}
		next[key] = f.Default
	}
	b, err := MarshalTOML(next)
	if err != nil {
		return nil, nil, err
	}
	validated, err := Parse(b)
	if err != nil {
		return nil, nil, err
	}
	return validated, validated.Diff(cur), nil
}

// Get returns a single field's value (redacted if sensitive) and its Schema metadata.
func Get(cur Values, key string) (Field, any, error) {
	f, ok := findField(key)
	if !ok {
		return Field{}, nil, Invalid{Field: key, Reason: "未知配置字段"}
	}
	if f.Sensitive {
		return f, "[redacted]", nil
	}
	return f, cur[key], nil
}
