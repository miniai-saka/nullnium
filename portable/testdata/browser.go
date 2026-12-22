package main

import (
	"encoding/json"
	"os"
)

func main() {
	payload, _ := json.Marshal(os.Args[1:])
	if err := os.WriteFile(os.Getenv("NULLNIUM_PORTABLE_SMOKE_OUTPUT"), payload, 0600); err != nil {
		panic(err)
	}
}
