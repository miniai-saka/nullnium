package main

import (
	"fmt"
	"os"
	"os/exec"
)

func configureProcess(command *exec.Cmd)    {}
func prepareRuntime(directory string) error { return nil }
func showError(message string)              { fmt.Fprintln(os.Stderr, message) }
