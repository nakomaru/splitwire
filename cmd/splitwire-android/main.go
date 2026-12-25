//go:build linux

// Command splitwire-android is the engine of the Android app, which starts
// it and passes the name of the socket where it listens. With the argument
// tool it answers one question about a configuration instead.
package main

import (
	"log"
	"net"
	"os"

	"splitwire/internal/phone"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("this program belongs to the SplitWire app")
	}
	if os.Args[1] == "tool" {
		if err := phone.Tool(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: "@" + os.Args[1], Net: "unix"})
	if err != nil {
		log.Fatal(err)
	}
	if err := phone.Serve(c); err != nil {
		log.Fatal(err)
	}
}
