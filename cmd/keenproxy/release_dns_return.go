package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const dnsReturnRecordName = "dns-return"

// dnsReturnRecord binds a terminal checkpoint to the original installer,
// its global lock directory, and the service action it owns.
type dnsReturnRecord struct {
	Owner        string
	BootID       string
	PID          int
	Start        string
	Device       uint64
	Inode        uint64
	ActionDevice uint64
	ActionInode  uint64
	Returned     bool
	Guards       string
	Digests      [4][sha256.Size]byte
	Policy       [sha256.Size]byte
}

type dnsReturnPaths struct {
	root   string
	state  string
	lock   string
	device uint64
	inode  uint64
}

func rootOwned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func privateDNSReturnDir(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || !rootOwned(info) || info.Mode() != os.ModeDir|0o700 {
		return nil, fmt.Errorf("%s is not a private root-owned directory", path)
	}
	return info, nil
}

func openDNSReturnFile(path string, private bool) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	mode := info.Mode()
	if !mode.IsRegular() || !rootOwned(info) || mode&0o022 != 0 || private && mode != 0o600 {
		file.Close()
		return nil, fmt.Errorf("%s is not a root-owned regular file with safe permissions", path)
	}
	return file, nil
}

func readDNSReturnFile(path string) ([]byte, error) {
	file, err := openDNSReturnFile(path, true)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const maxSize = 4096
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if len(data) > maxSize {
		return nil, fmt.Errorf("%s exceeds the DNS checkpoint size limit", path)
	}
	return data, err
}

// The bootstrap keeps descriptor 9 open across verification, DNS handoff,
// forwarding cleanup, and lock removal. Check that it covers this exact lock.
func lockedDNSReturnPaths(state string) (dnsReturnPaths, error) {
	state = filepath.Clean(state)
	root, ok := strings.CutSuffix(state, "/var/run/keenproxy")
	if !ok || !filepath.IsAbs(state) {
		return dnsReturnPaths{}, errors.New("invalid native DNS state directory")
	}
	root = filepath.Join("/", root)
	lock := filepath.Join(root, "var/lock/keenproxy-install.lock")
	info, err := privateDNSReturnDir(lock)
	if err != nil {
		return dnsReturnPaths{}, err
	}
	dir := os.NewFile(9, lock)
	defer dir.Close()
	held, err := dir.Stat()
	if err != nil || !os.SameFile(info, held) || syscall.Flock(9, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return dnsReturnPaths{}, errors.New("cannot verify the held global installer lock")
	}
	id := info.Sys().(*syscall.Stat_t)
	return dnsReturnPaths{root: root, state: state, lock: lock, device: uint64(id.Dev), inode: id.Ino}, nil
}

func (p dnsReturnPaths) actionDir() string { return filepath.Join(p.state, "action.lock") }

func (p dnsReturnPaths) owner() (string, error) {
	action := p.actionDir()
	if _, err := privateDNSReturnDir(action); err != nil {
		return "", fmt.Errorf("cannot verify the retained service action: %w", err)
	}
	data, err := readDNSReturnFile(filepath.Join(action, "owner"))
	if err != nil {
		return "", fmt.Errorf("cannot verify the retained service owner: %w", err)
	}
	owner := strings.TrimSuffix(string(data), "\n")
	return owner, p.checkOwnerPath(owner, false)
}

func (p dnsReturnPaths) checkOwnerPath(owner string, allowAbsent bool) error {
	parent := filepath.Join(p.root, "usr/share/keenproxy")
	clean := filepath.Clean(owner)
	suffix, staged := strings.CutPrefix(filepath.Base(clean), "keenproxy-release.")
	if !filepath.IsAbs(owner) || filepath.Dir(clean) != parent || !staged || len(suffix) != 6 ||
		strings.ContainsFunc(suffix, func(c rune) bool {
			return c < '0' || c > '9' && c < 'A' || c > 'Z' && c < 'a' || c > 'z'
		}) {
		return errors.New("service action does not belong to a staged release")
	}
	_, err := privateDNSReturnDir(clean)
	if allowAbsent && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (p dnsReturnPaths) digests(owner string) ([4][sha256.Size]byte, error) {
	var digests [4][sha256.Size]byte
	for i, path := range []string{
		filepath.Join(owner, "dns-handoff"),
		filepath.Join(p.root, "usr/bin/keenproxy"),
		filepath.Join(p.root, "etc/init.d/keenproxy"),
		filepath.Join(p.root, "etc/keenproxy/config.yaml"),
	} {
		file, err := openDNSReturnFile(path, false)
		if err != nil {
			return digests, err
		}
		h := sha256.New()
		_, err = io.Copy(h, file)
		if err := errors.Join(err, file.Close()); err != nil {
			return digests, err
		}
		copy(digests[i][:], h.Sum(nil))
	}
	return digests, nil
}

func dnsReturnBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(strings.TrimSpace(string(data))) != 36 {
		return "", errors.New("cannot verify the current boot identity")
	}
	return strings.TrimSpace(string(data)), nil
}

func dnsReturnProcessStart(pid int) (string, error) {
	start, err := readMaintenanceProcessStart(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", err
	}
	if ticks, err := strconv.ParseUint(start, 10, 64); err != nil || ticks == 0 {
		return "", errors.New("invalid installer process start time")
	}
	return start, nil
}

func dnsReturnPolicyDigest(policy daemon.ReleaseDNSPolicy) ([sha256.Size]byte, error) {
	payload, err := json.Marshal(policy)
	return sha256.Sum256(payload), err
}

func validDNSReturnGuards(guards string) bool {
	return guards == "00" || guards == "01" || guards == "10" || guards == "11"
}

func recordDNSReturn(state, guards string) error {
	if !validDNSReturnGuards(guards) {
		return errors.New("invalid DNS return guard state")
	}
	p, err := lockedDNSReturnPaths(state)
	if err != nil {
		return err
	}
	path := filepath.Join(p.lock, dnsReturnRecordName)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("global installer lock already contains a DNS return record or cannot be verified")
	}
	owner, err := p.owner()
	if err != nil {
		return err
	}
	digests, err := p.digests(owner)
	if err != nil {
		return err
	}
	guarded, err := readReleaseOwner(p.state, true)
	if err != nil || guarded.Token != owner {
		return errors.New("cannot verify the guarded DNS policy for this checkpoint")
	}
	policy, err := dnsReturnPolicyDigest(guarded.Policy)
	if err != nil {
		return err
	}
	boot, err := dnsReturnBootID()
	if err != nil {
		return err
	}
	pid := os.Getppid()
	if pid <= 1 {
		return errors.New("cannot identify the installer process")
	}
	start, err := dnsReturnProcessStart(pid)
	if err != nil {
		return fmt.Errorf("cannot read installer process identity: %w", err)
	}
	action, err := privateDNSReturnDir(p.actionDir())
	if err != nil {
		return err
	}
	id := action.Sys().(*syscall.Stat_t)
	record := dnsReturnRecord{
		Owner: owner, BootID: boot, PID: pid, Start: start, Device: p.device, Inode: p.inode,
		ActionDevice: uint64(id.Dev), ActionInode: id.Ino, Guards: guards, Digests: digests, Policy: policy,
	}
	return writeDNSReturnRecord(path, record)
}

func writeDNSReturnRecord(path string, record dnsReturnRecord) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dns-return-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := errors.Join(json.NewEncoder(tmp).Encode(record), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Read the record under the original directory lease. The fresh installer
// can finish its own transaction, while resume must prove it has gone away.
func (p dnsReturnPaths) readRecord(allowInstaller bool) (dnsReturnRecord, error) {
	var record dnsReturnRecord
	data, err := readDNSReturnFile(filepath.Join(p.lock, dnsReturnRecordName))
	if err != nil {
		return record, fmt.Errorf("no verified DNS return checkpoint for the global lock: %w", err)
	}
	if err := json.Unmarshal(data, &record); err != nil || record.PID <= 1 || record.ActionInode == 0 || !validDNSReturnGuards(record.Guards) ||
		record.Device != p.device || record.Inode != p.inode {
		return record, errors.New("DNS return checkpoint does not belong to this global installer lock")
	}
	ticks, err := strconv.ParseUint(record.Start, 10, 64)
	if err != nil || ticks == 0 {
		return record, errors.New("invalid recorded installer process start time")
	}
	boot, err := dnsReturnBootID()
	if err != nil || boot != record.BootID {
		return record, errors.New("cannot verify the installer belongs to this boot")
	}
	start, err := dnsReturnProcessStart(record.PID)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return record, fmt.Errorf("cannot determine whether the previous installer has ended: %w", err)
	}
	if start == record.Start && (!allowInstaller || os.Getppid() != record.PID) {
		return record, errors.New("the previous installer process is still present")
	}
	return record, nil
}

func verifyDNSReturn(state string) error {
	p, err := lockedDNSReturnPaths(state)
	if err != nil {
		return err
	}
	record, err := p.readRecord(false)
	if err != nil {
		return err
	}
	if record.Returned {
		if err := p.verifyFinalOwner(record); err != nil {
			return err
		}
		fmt.Printf("%s\n0 0 done\n", record.Owner)
		return nil
	}
	if err := p.verifyActiveReturn(record); err != nil {
		return err
	}
	fmt.Printf("%s\n%c %c pending\n", record.Owner, record.Guards[0], record.Guards[1])
	return nil
}

func (p dnsReturnPaths) verifyActiveReturn(record dnsReturnRecord) error {
	if err := p.verifyFinalOwner(record); err != nil {
		return err
	}
	owner, err := p.owner()
	if err != nil {
		return err
	}
	if record.Owner != owner {
		return errors.New("DNS return checkpoint belongs to another service action")
	}
	digests, err := p.digests(owner)
	if err != nil {
		return err
	}
	if digests != record.Digests {
		return errors.New("staged or installed files changed; retaining DNS protection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	live, err := liveReleasePolicy(ctx, p.state)
	if err != nil {
		return fmt.Errorf("cannot verify live DNS policy: %w", err)
	}
	digest, err := dnsReturnPolicyDigest(live)
	if err != nil || digest != record.Policy {
		return errors.New("live DNS policy differs from the checkpoint")
	}
	return nil
}

func preflightDNSReturn(state string) error {
	p, err := lockedDNSReturnPaths(state)
	if err != nil {
		return err
	}
	if _, err := p.owner(); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(p.lock, dnsReturnRecordName)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot reserve a new DNS return checkpoint")
	}
	probe := filepath.Join(p.lock, "dns-return.preflight")
	if err := writeDNSReturnRecord(probe, dnsReturnRecord{}); err != nil {
		return fmt.Errorf("cannot write the DNS return checkpoint directory: %w", err)
	}
	return os.Remove(probe)
}

func confirmDNSReturn(state string) error {
	p, err := lockedDNSReturnPaths(state)
	if err != nil {
		return err
	}
	record, err := p.readRecord(true)
	if err != nil {
		return err
	}
	if record.Returned {
		return p.verifyFinalOwner(record)
	}
	if err := p.verifyActiveReturn(record); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	run := netfilter.ExecRunner{}
	if err := verifyNoHandoff(ctx, run); err != nil {
		return err
	}
	for i, tool := range []string{"iptables", "ip6tables"} {
		if record.Guards[i] != '1' {
			continue
		}
		rules, err := run.Output(ctx, filepath.Join(p.root, "usr/sbin", tool), "-w", "-t", "filter", "-S", "FORWARD")
		if err != nil {
			return fmt.Errorf("cannot verify forwarding guard removal: %w", err)
		}
		if strings.Contains(string(rules), "keenproxy-release-guard") {
			return errors.New("a recorded forwarding guard is still installed")
		}
	}
	record.Returned = true
	return writeDNSReturnRecord(filepath.Join(p.lock, dnsReturnRecordName), record)
}

// Accept a partially removed action only after terminal confirmation,
// and never confuse an empty foreign action with this one's directory.
func (p dnsReturnPaths) verifyFinalOwner(record dnsReturnRecord) error {
	if err := p.checkOwnerPath(record.Owner, record.Returned); err != nil {
		return err
	}
	action, err := privateDNSReturnDir(p.actionDir())
	if record.Returned && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	id := action.Sys().(*syscall.Stat_t)
	if uint64(id.Dev) != record.ActionDevice || id.Ino != record.ActionInode {
		return errors.New("DNS return checkpoint belongs to another service action")
	}
	path := filepath.Join(p.actionDir(), "owner")
	data, err := readDNSReturnFile(path)
	if record.Returned && errors.Is(err, os.ErrNotExist) {
		entries, err := os.ReadDir(p.actionDir())
		if err == nil && len(entries) == 0 {
			return nil
		}
	}
	if err != nil || strings.TrimSuffix(string(data), "\n") != record.Owner {
		return errors.New("DNS return checkpoint belongs to another service action")
	}
	return nil
}

func finalizeDNSReturn(state string) error {
	p, err := lockedDNSReturnPaths(state)
	if err != nil {
		return err
	}
	record, err := p.readRecord(true)
	if err != nil {
		return err
	}
	if !record.Returned {
		return errors.New("DNS return is not confirmed; retaining installer locks")
	}
	if err := p.verifyFinalOwner(record); err != nil {
		return err
	}
	if _, err := os.Lstat(p.actionDir()); err == nil {
		if err := verifyAndRemoveAction(p, record); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(p.lock)
	if err != nil || len(entries) != 1 || entries[0].Name() != dnsReturnRecordName {
		return errors.New("unexpected contents in the global installer lock")
	}
	retiredParent, err := os.MkdirTemp(filepath.Dir(p.lock), ".keenproxy-retired-")
	if err != nil {
		return err
	}
	// Retire the lock name and its proof together. A kill after this rename
	// can leave private debris but cannot strand the global installer name.
	retired := filepath.Join(retiredParent, "lock")
	if err := os.Rename(p.lock, retired); err != nil {
		return errors.Join(err, os.Remove(retiredParent))
	}
	return errors.Join(os.RemoveAll(record.Owner), os.Remove(filepath.Join(retired, dnsReturnRecordName)), os.Remove(retired), os.Remove(retiredParent))
}

func verifyAndRemoveAction(p dnsReturnPaths, record dnsReturnRecord) error {
	if err := p.verifyFinalOwner(record); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(p.actionDir(), "owner")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(p.actionDir())
}
