//go:build !windows

package tunnel

func isRefusal(error) bool { return false }
