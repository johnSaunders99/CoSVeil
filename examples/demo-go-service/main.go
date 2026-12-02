//go:build go1.17
// +build go1.17

// Command harbor is a 100% synthetic booking service. It reads and writes one
// JSON value per request on standard streams; it never opens a network port.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"example.test/harbor/mooring"
)

func main() {
	input, output := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var request mooring.Booking
		if err := input.Decode(&request); err == io.EOF {
			return
		} else if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		free, err := (mooring.MooringPolicy{}).FreeSlots(request)
		reply := mooring.Decision{Free: free}
		if err != nil {
			reply.ErrorText = err.Error()
		}
		if err := output.Encode(reply); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
