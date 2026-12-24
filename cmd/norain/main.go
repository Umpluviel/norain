package main

import (
	"norain.local/norain/internal/app"
	"os"
)

func main() { os.Exit(app.Run("C1", os.Args[1:])) }
