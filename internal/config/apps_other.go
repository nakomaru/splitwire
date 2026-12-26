//go:build !windows

package config

// ExpandApp expands one App entry. Outside Windows an app is a word that the
// platform gives meaning to, with * for any part of it: a package name on
// Android, or a device of the network on a router.
func ExpandApp(a string) ([]string, error) { return []string{a}, nil }
