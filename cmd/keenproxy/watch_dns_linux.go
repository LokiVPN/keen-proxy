//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// watchServiceDNS is called only to identify support or signal a failed
// process. The periodic observer runs without a second Go runtime.
func watchServiceDNS(action, state string) error {
	if !isOpenWrt() || os.Geteuid() != 0 {
		return errors.New("requires native OpenWrt root")
	}
	if action == "protocol" {
		fd, err := unix.PidfdOpen(os.Getpid(), 0)
		if err != nil {
			return err
		}
		_ = unix.Close(fd)
		fmt.Println("1")
		return nil
	}
	pidText, birth, ok := strings.Cut(action, "/")
	pid, err := strconv.Atoi(pidText)
	if !ok || err != nil || pid <= 1 || birth == "" {
		return errors.New("expected a PID and kernel start time")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	proc := fmt.Sprintf("/proc/%d", pid)
	target, err := os.Readlink(filepath.Join(proc, "exe"))
	if err != nil || target != executable {
		return errors.New("DNS progress target changed")
	}
	raw, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		return err
	}
	end := strings.LastIndexByte(string(raw), ')')
	fields := strings.Fields(string(raw[end+1:]))
	if end == -1 || len(fields) < 20 || fields[19] != birth {
		return errors.New("DNS progress target start time changed")
	}
	if _, err := os.Lstat(filepath.Join(state, "action.lock")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("operator action superseded the DNS progress observation")
	}
	return unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
}
