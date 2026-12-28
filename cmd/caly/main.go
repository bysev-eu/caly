package main

import (
	"os"

	"caly/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
