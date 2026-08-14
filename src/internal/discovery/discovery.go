// Package discovery finds live host:port endpoints in a VLAN using a plain TCP-connect scan.
package discovery

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"tlsvlanscanner/internal/plugin"
)

type Config struct {
	CIDR string
	// Ports probed against hosts confirmed alive.
	Ports []int
	// ProbePorts are used in phase 1 to detect that a host exists.
	ProbePorts []int
	// Concurrency for phase 2 (full port scan of live hosts).
	Concurrency int
	// DiscoveryConcurrency for phase 1.
	DiscoveryConcurrency int
	// Timeout for phase 2 connections.
	Timeout time.Duration
	// DiscoveryTimeout for phase 1.
	DiscoveryTimeout time.Duration
	// Progress receives human-readable status lines.
	Progress io.Writer
}

func (c Config) withDefaults() Config {
	if c.Concurrency <= 0 {
		c.Concurrency = 100
	}
	if c.DiscoveryConcurrency <= 0 {
		c.DiscoveryConcurrency = 512
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.DiscoveryTimeout <= 0 {
		c.DiscoveryTimeout = 800 * time.Millisecond
	}
	if len(c.ProbePorts) == 0 {
		// Ports common enough that a live host on a corporate segment almost always answers on at least one.
		c.ProbePorts = []int{443, 80, 22, 445, 3389, 8443}
	}
	return c
}

// Sweep returns every live host:port target in the configured range.
func Sweep(ctx context.Context, cfg Config) ([]plugin.Target, error) {
	cfg = cfg.withDefaults()

	ips, err := hostsInCIDR(cfg.CIDR)
	if err != nil {
		return nil, err
	}

	logf(cfg, "phase 1: probing %d address(es) on %d port(s) [timeout %s, concurrency %d]\n",
		len(ips), len(cfg.ProbePorts), cfg.DiscoveryTimeout, cfg.DiscoveryConcurrency)

	start := time.Now()
	liveHosts := findLiveHosts(ctx, cfg, ips)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discovery stopped: %w", err)
	}
	logf(cfg, "phase 1 complete in %s: %d host(s) alive\n",
		time.Since(start).Round(time.Millisecond), len(liveHosts))

	if len(liveHosts) == 0 {
		return nil, nil
	}

	logf(cfg, "phase 2: scanning %d port(s) on %d live host(s) [timeout %s, concurrency %d]\n",
		len(cfg.Ports), len(liveHosts), cfg.Timeout, cfg.Concurrency)

	start = time.Now()
	targets := scanPorts(ctx, cfg, liveHosts)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discovery stopped: %w", err)
	}
	logf(cfg, "phase 2 complete in %s: %d open target(s)\n",
		time.Since(start).Round(time.Millisecond), len(targets))

	return targets, nil
}

// findLiveHosts probes each address on the probe ports and returns the addresses that answered on at least one.
func findLiveHosts(ctx context.Context, cfg Config, ips []string) []string {
	jobs := make(chan string)
	results := make(chan string)
	var wg sync.WaitGroup

	var probed int64

	for i := 0; i < cfg.DiscoveryConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				// Discovery dominates the runtime of a large segment,
				// so a stop that is only honoured afterwards would feel
				// like it did nothing.
				select {
				case <-ctx.Done():
					return
				default:
				}
				if anyPortOpen(host, cfg.ProbePorts, cfg.DiscoveryTimeout) {
					results <- host
				}
				n := atomic.AddInt64(&probed, 1)
				if cfg.Progress != nil && n%64 == 0 {
					logf(cfg, "  probed %d/%d addresses\n", n, len(ips))
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, ip := range ips {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var live []string
	for host := range results {
		live = append(live, host)
	}
	return live
}

// scanPorts probes the full port list against confirmed live hosts.
func scanPorts(ctx context.Context, cfg Config, hosts []string) []plugin.Target {
	type job struct {
		host string
		port int
	}

	jobs := make(chan job)
	results := make(chan plugin.Target)
	var wg sync.WaitGroup

	for i := 0; i < cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				if dialOK(j.host, j.port, cfg.Timeout) {
					results <- plugin.Target{Host: j.host, Port: j.port}
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, host := range hosts {
			for _, port := range cfg.Ports {
				select {
				case <-ctx.Done():
					return
				case jobs <- job{host: host, port: port}:
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	var targets []plugin.Target
	for t := range results {
		targets = append(targets, t)
	}
	return targets
}

func dialOK(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func logf(cfg Config, format string, args ...interface{}) {
	if cfg.Progress == nil {
		return
	}
	fmt.Fprintf(cfg.Progress, format, args...)
}

func hostsInCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var ips []string
	for cur := cloneIP(ip.Mask(ipnet.Mask)); ipnet.Contains(cur); incIP(cur) {
		ips = append(ips, cur.String())
	}
	// Drop network and broadcast addresses for a typical IPv4 range.
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func cloneIP(ip net.IP) net.IP {
	out := make(net.IP, len(ip))
	copy(out, ip)
	return out
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

// anyPortOpen probes every port at once and returns as soon as one
// answers. Probing sequentially made a dead address cost one timeout
// per port, which dominates the sweep because most of a /24 is empty.
// In parallel a dead address costs a single timeout regardless of how
// many ports are checked, so adding probe ports no longer slows the
// scan.
func anyPortOpen(host string, ports []int, timeout time.Duration) bool {
	if len(ports) == 0 {
		return false
	}
	found := make(chan bool, len(ports))
	for _, port := range ports {
		go func(p int) {
			found <- dialOK(host, p, timeout)
		}(port)
	}
	open := false
	for range ports {
		if <-found {
			open = true
			// Keep draining: the remaining dials finish on their own
			// deadline and would otherwise leak goroutines.
		}
	}
	return open
}
