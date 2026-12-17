package daemon

import "os"

// DNSProgress reports the local probe target without waiting for an Apply
// holding the runtime lock. A busy state grants a bounded grace in the observer.
type DNSProgress struct {
	PID      int
	Address  string
	Key      string
	Inactive bool
}

func (d *Daemon) DNSProgress() DNSProgress {
	p := DNSProgress{PID: os.Getpid()}
	if !d.mu.TryLock() {
		return p
	}
	defer d.mu.Unlock()
	if d.dns != nil {
		p.Address, p.Key = d.dns.Addr(), d.opt.DNSProgressKey
	} else {
		p.Inactive = d.startupBlocked != nil
	}
	return p
}
