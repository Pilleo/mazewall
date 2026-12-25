package main

import (
	"os"

	"github.com/inspektor-gadget/inspektor-gadget/cmd/common/image"
)

// Keep OCI gadget build/packaging mechanics in Inspektor Gadget's maintained command.
func main() {
	if err := image.NewBuildCmd().Execute(); err != nil {
		os.Exit(1)
	}
}
