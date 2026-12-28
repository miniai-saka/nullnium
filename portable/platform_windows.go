package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Chrome is a GUI application; its main window must not receive SW_HIDE.
func configureProcess(command *exec.Cmd) {}

func extendedPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(absolute, `\\?\`) {
		return absolute, nil
	}
	if strings.HasPrefix(absolute, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(absolute, `\\`), nil
	}
	return `\\?\` + absolute, nil
}

func prepareRuntime(directory string) error {
	path, err := extendedPath(directory)
	if err != nil {
		return err
	}
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		return fmt.Errorf("SystemRoot is missing; cannot prepare Windows sandbox file permissions")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Only public runtime files receive read/execute access. UserData is outside
	// this extraction directory and keeps its existing private permissions.
	command := exec.CommandContext(ctx, filepath.Join(systemRoot, "System32", "icacls.exe"), path,
		"/grant:r", "*S-1-15-2-1:(OI)(CI)(RX)", "*S-1-15-2-2:(OI)(CI)(RX)", "/T", "/Q")
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000} // CREATE_NO_WINDOW for icacls.
	if output, err := command.CombinedOutput(); err != nil {
		if len(output) > 2048 {
			output = output[:2048]
		}
		return fmt.Errorf("cannot prepare Windows sandbox file permissions: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
func showError(message string) {
	title, _ := syscall.UTF16PtrFromString("nullnium")
	text, _ := syscall.UTF16PtrFromString(message)
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), 0x10)
}
