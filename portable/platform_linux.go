package main

import (
	"fmt"
	"os"
	"os/exec"
)

func configureProcess(command *exec.Cmd) {}
func showError(message string)           { fmt.Fprintln(os.Stderr, message) }
