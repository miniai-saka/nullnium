// Copyright (c) 2026 miniai-saka. Licensed under the MIT license.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bodgit/sevenzip"
)

const footerMagic = "NULLNIUM_7Z_V1__"
const footerSize = 64
const unpackLimit = 20 * 1024 * 1024 * 1024

func safePath(root, name string) (string, error) {
	name = filepath.FromSlash(strings.ReplaceAll(name, "\\", "/"))
	if !filepath.IsLocal(name) || strings.ContainsAny(name, ":\x00") {
		return "", errors.New("unsafe archive entry")
	}
	path := filepath.Join(root, name)
	relative, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(relative) {
		return "", errors.New("archive path escaped extraction directory")
	}
	return path, nil
}

func extract(reader io.ReaderAt, size int64, root string) error {
	archive, err := sevenzip.NewReader(reader, size)
	if err != nil {
		return err
	}
	if len(archive.File) > 50000 {
		return errors.New("too many archive entries")
	}
	var total uint64
	for _, entry := range archive.File {
		path, err := safePath(root, entry.Name)
		if err != nil {
			return err
		}
		info := entry.FileHeader.FileInfo()
		if info.IsDir() {
			if err := os.MkdirAll(path, 0700); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() || entry.UncompressedSize > unpackLimit-total {
			return errors.New("unsupported archive entry")
		}
		total += entry.UncompressedSize
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		input, err := entry.Open()
		if err != nil {
			return err
		}
		output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm()|0600)
		if err != nil {
			input.Close()
			return err
		}
		count, copyErr := io.Copy(output, io.LimitReader(input, int64(entry.UncompressedSize)+1))
		closeErr := output.Close()
		input.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if uint64(count) != entry.UncompressedSize {
			return errors.New("archive size mismatch")
		}
	}
	return nil
}

func run() (result error) {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	profile := filepath.Join(filepath.Dir(executable), "UserData")
	if err := os.MkdirAll(profile, 0700); err != nil {
		return err
	}
	logPath := filepath.Join(profile, "nullnium-startup.log")
	startupLog, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("cannot create startup log: %w", err)
	}
	defer startupLog.Close()
	logger := log.New(startupLog, "", log.LstdFlags|log.LUTC)
	logger.Println("verifying embedded browser archive")
	defer func() {
		if result != nil {
			logger.Printf("startup failed: %v", result)
			result = fmt.Errorf("%w\nStartup log: %s", result, logPath)
		}
	}()
	file, err := os.Open(executable)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() < footerSize {
		return errors.New("portable payload is missing")
	}
	var footer [footerSize]byte
	if _, err := file.ReadAt(footer[:], info.Size()-footerSize); err != nil {
		return err
	}
	if string(footer[:16]) != footerMagic {
		return errors.New("portable payload footer is invalid")
	}
	offset := binary.LittleEndian.Uint64(footer[16:24])
	size := binary.LittleEndian.Uint64(footer[24:32])
	if offset > uint64(info.Size()-footerSize) || size != uint64(info.Size()-footerSize)-offset {
		return errors.New("portable payload size is invalid")
	}
	section := io.NewSectionReader(file, int64(offset), int64(size))
	hash := sha256.New()
	if _, err := io.Copy(hash, section); err != nil {
		return err
	}
	actual := hash.Sum(nil)
	if !equalDigest(actual, footer[32:]) {
		return errors.New("portable payload checksum failed")
	}
	identity := hex.EncodeToString(actual)
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	cache = filepath.Join(cache, "nullnium", "portable")
	if err := os.MkdirAll(cache, 0700); err != nil {
		return err
	}
	directory := filepath.Join(cache, identity)
	marker := filepath.Join(directory, ".complete")
	if data, err := os.ReadFile(marker); err != nil || string(data) != identity {
		logger.Println("extracting browser runtime; first launch can take about a minute")
		extractStarted := time.Now()
		temporary, err := os.MkdirTemp(cache, "extract-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(temporary)
		if err := extract(section, int64(size), temporary); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(temporary, ".complete"), []byte(identity), 0600); err != nil {
			return err
		}
		if err := os.Rename(temporary, directory); err != nil {
			if data, second := os.ReadFile(marker); second != nil || string(data) != identity {
				return err
			}
		}
		logger.Printf("browser extraction completed in %.1f seconds", time.Since(extractStarted).Seconds())
	} else {
		logger.Println("using existing browser extraction")
	}
	logger.Println("preparing sandbox runtime file permissions")
	if err := prepareRuntime(directory); err != nil {
		return err
	}
	logger.Println("sandbox runtime file permissions ready")
	name := "chrome"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	browser := filepath.Join(directory, name)
	if runtime.GOOS != "windows" {
		for _, name := range []string{"chrome", "chrome_crashpad_handler", "chrome-sandbox", "nullnium-vpn", "nullnium-netstack"} {
			if err := os.Chmod(filepath.Join(directory, name), 0700); err != nil && name == "chrome" {
				return err
			}
		}
	}
	arguments := append([]string{"--user-data-dir=" + profile}, os.Args[1:]...)
	command := exec.Command(browser, arguments...)
	command.Dir = directory
	command.Env = append(os.Environ(), "NULLNIUM_PORTABLE_ORIGIN="+executable)
	// Explorer launches a GUI executable without console handles. Keep the
	// browser's handles valid and retain diagnostics when no terminal exists.
	if _, err := os.Stdin.Stat(); err == nil {
		command.Stdin = os.Stdin
	}
	command.Stdout, command.Stderr = startupLog, startupLog
	if _, err := os.Stdout.Stat(); err == nil {
		command.Stdout = os.Stdout
	}
	if _, err := os.Stderr.Stat(); err == nil {
		command.Stderr = os.Stderr
	}
	configureProcess(command)
	if err := command.Start(); err != nil {
		return err
	}
	logger.Printf("browser started with process ID %d", command.Process.Pid)
	result = command.Wait()
	if command.ProcessState != nil {
		logger.Printf("browser exited with code %d", command.ProcessState.ExitCode())
	}
	return result
}

func equalDigest(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var difference byte
	for i := range a {
		difference |= a[i] ^ b[i]
	}
	return difference == 0
}

func main() {
	if err := run(); err != nil {
		showError(fmt.Sprintf("nullnium could not start.\n%v", err))
		os.Exit(1)
	}
}
