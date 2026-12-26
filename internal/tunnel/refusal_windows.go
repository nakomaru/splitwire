package tunnel

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isRefusal(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAENETRESET)
}
