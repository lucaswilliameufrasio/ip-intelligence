package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"ip-intelligence/internal/app"
)

func main() {
	if e := app.Run(os.Args[1:], "https://api.ipinfo.io"); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
