package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func expandEnv(s string) (string, error) {
	src, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return "", err
	}
	n, err := windows.ExpandEnvironmentStrings(src, nil, 0)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, n)
	if _, err := windows.ExpandEnvironmentStrings(src, &buf[0], n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// ExpandApp expands one App entry to the paths it names: itself with
// environment variables expanded, or the files its glob matches.
func ExpandApp(a string) ([]string, error) {
	p, err := expandEnv(a)
	if err != nil {
		return nil, fmt.Errorf("App %s: %w", a, err)
	}
	if strings.Contains(p, "%") {
		return nil, fmt.Errorf("App %s: undefined variable in %s", a, p)
	}
	if !filepath.IsAbs(p) {
		return nil, fmt.Errorf("App %s: path must be absolute", a)
	}
	if !strings.ContainsAny(p, "*?[") {
		return []string{filepath.Clean(p)}, nil
	}
	matches, err := filepath.Glob(p)
	if err != nil {
		return nil, fmt.Errorf("App %s: %w", a, err)
	}
	return matches, nil
}
