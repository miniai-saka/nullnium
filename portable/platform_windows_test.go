package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestBrowserDoesNotReceiveHiddenStartupState(t *testing.T) {
	command := exec.Command("chrome.exe")
	configureProcess(command)
	if command.SysProcAttr != nil && command.SysProcAttr.HideWindow {
		t.Fatal("browser main window would receive SW_HIDE")
	}
}

func TestRuntimePermissionsIncludeSandboxReadExecuteOnLongPaths(t *testing.T) {
	root := t.TempDir()
	directory := root
	for len(directory) < 290 {
		directory = filepath.Join(directory, "runtime with spaces")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, "chrome.exe")
	if err := os.WriteFile(file, []byte("public runtime fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ {
		if err := prepareRuntime(root); err != nil {
			t.Fatal(err)
		}
	}
	path, err := extendedPath(file)
	if err != nil || !strings.HasPrefix(path, `\\?\`) {
		t.Fatal("missing extended path", err)
	}
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	advapi := syscall.NewLazyDLL("advapi32.dll")
	var dacl, descriptor uintptr
	code, _, _ := advapi.NewProc("GetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), 1, 4,
		0, 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&descriptor)))
	if code != 0 {
		t.Fatal(syscall.Errno(code))
	}
	defer syscall.LocalFree(syscall.Handle(descriptor))
	if dacl == 0 {
		t.Fatal("runtime must have a real DACL")
	}
	type aclHeader struct {
		revision, reserved   byte
		size, count, padding uint16
	}
	found := map[string]bool{"S-1-15-2-1": false, "S-1-15-2-2": false}
	for index := uint16(0); index < (*aclHeader)(unsafe.Pointer(dacl)).count; index++ {
		var ace uintptr
		ok, _, err := advapi.NewProc("GetAce").Call(dacl, uintptr(index), uintptr(unsafe.Pointer(&ace)))
		if ok == 0 {
			t.Fatal(err)
		}
		if *(*byte)(unsafe.Pointer(ace)) != 0 {
			continue // ACCESS_ALLOWED_ACE_TYPE
		}
		sid, err := (*syscall.SID)(unsafe.Pointer(ace + 8)).String()
		if err != nil {
			t.Fatal(err)
		}
		if _, expected := found[sid]; !expected {
			continue
		}
		mask := *(*uint32)(unsafe.Pointer(ace + 4))
		if mask != 0x1200a9 { // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
			t.Fatal("sandbox ACE must allow read/execute without write/delete/ownership rights")
		}
		found[sid] = true
	}
	for sid, present := range found {
		if !present {
			t.Fatal("missing sandbox runtime ACE", sid)
		}
	}
}
