package main

import (
	"os"

	"github.com/smartcard-go/epost/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
