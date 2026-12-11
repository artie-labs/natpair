package network_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/artie-labs/natpair/internal/config"
	"github.com/artie-labs/natpair/internal/instance"
	"github.com/artie-labs/natpair/internal/mocks"
	"github.com/artie-labs/natpair/internal/network"
)

const sharedMAC = "02:00:00:00:00:01"

func testConfig(t *testing.T) config.NAT {
	cfg, err := config.LoadNAT("../config/testdata/nat.json")
	require.NoError(t, err)
	cfg.ProtectedCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.16.0/20"), netip.MustParsePrefix("10.0.32.0/20")}
	cfg.Instance = instance.Facts{ID: "i-test", PrivateIP: netip.MustParseAddr("10.0.1.10"), PublicIP: netip.MustParseAddr("192.0.2.10"), Interface: "ens5", VPCCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}}
	return cfg
}

// commandLog records commands and answers the ones whose output matters.
type commandLog struct {
	commands  []string
	inputs    []string
	responses map[string]string
	fail      map[string]error
}

func (l *commandLog) runner() *mocks.FakeRunner {
	runner := &mocks.FakeRunner{}
	respond := func(name string, args []string, input string) (string, error) {
		line := strings.Join(append([]string{name}, args...), " ")
		l.commands = append(l.commands, line)
		if input != "" {
			l.inputs = append(l.inputs, input)
		}
		if err, ok := l.fail[line]; ok {
			delete(l.fail, line)
			return "", err
		}
		if response, ok := l.responses[line]; ok {
			return response, nil
		}
		switch line {
		case "ip -j link":
			return `[{"ifname":"lo","address":"00:00:00:00:00:00"},{"ifname":"ens6","address":"` + sharedMAC + `"}]`, nil
		case "ip -j rule show table 7001":
			// Two rules already exist from an earlier run. `ip` leaves out
			// srclen for a single host.
			return `[{"priority":7001,"src":"10.0.16.0","srclen":20,"table":"7001"},{"priority":7001,"src":"198.18.0.6","table":"7001"}]`, nil
		}
		return "", nil
	}
	runner.RunCalls(func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		return respond(name, args, "")
	})
	runner.RunWithInputCalls(func(_ context.Context, _ time.Duration, input, name string, args ...string) (string, error) {
		return respond(name, args, input)
	})
	return runner
}

func TestBootstrap(t *testing.T) {
	log := &commandLog{}
	fence := &mocks.FakeNetworkFence{}
	runner := log.runner()
	runner.RunCalls(func(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
		require.Equal(t, 1, fence.InstallCallCount(), "the fence must close forwarding before anything else")
		return log.runner().Run(ctx, timeout, name, args...)
	})
	cfg := testConfig(t)
	cfg.Instance.MemoryBytes = 4 << 30
	require.NoError(t, network.New(cfg, fence, runner).Bootstrap(t.Context()))
	assert.Contains(t, log.commands, "ip netns add natpair-own")
	assert.Contains(t, log.commands, "ip -n natpair-shared route replace default via 198.18.0.5")
	// Forwarding turns on only after the canaries exist, before SNAT is installed.
	forwarding := slices.Index(log.commands, "sysctl -qw net.ipv4.ip_forward=1")
	assert.Greater(t, forwarding, slices.Index(log.commands, "ip -n natpair-shared route replace default via 198.18.0.5"))
	// The host firewall's restore comes first, and SNAT's last.
	var restores []int
	for i, c := range log.commands {
		if c == "iptables-restore --noflush -w 1" {
			restores = append(restores, i)
		}
	}
	require.Len(t, restores, 3)
	assert.Less(t, forwarding, restores[2])
	// The conntrack settings exist only once the module is loaded.
	conntrackSettings := slices.IndexFunc(log.commands, func(c string) bool { return strings.Contains(c, "nf_conntrack_tcp_loose") })
	require.Contains(t, log.commands, "modprobe nf_conntrack")
	// Closed connections leave the table after 30 s instead of 120 s.
	assert.Contains(t, log.commands[conntrackSettings], " net.netfilter.nf_conntrack_tcp_timeout_time_wait=30")
	// The connection table matches conntrackd's limit, sized from the
	// instance's 4 GiB, not the kernel's default from memory.
	assert.Contains(t, log.commands, "sysctl -qw net.netfilter.nf_conntrack_max=524288 net.netfilter.nf_conntrack_buckets=524288")
	// New inbound connections to the NAT itself come only from the VPC or the
	// peer, because the shared ENI's security group lets the whole Internet
	// through.
	require.NotEmpty(t, log.inputs)
	assert.Equal(t, "*filter\n:NATPAIR_INPUT - [0:0]\n-F NATPAIR_INPUT\n"+
		"-A NATPAIR_INPUT -i lo -j ACCEPT\n"+
		"-A NATPAIR_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"+
		"-A NATPAIR_INPUT -s 10.0.0.0/16 -j ACCEPT\n"+
		"-A NATPAIR_INPUT -s 10.0.1.11/32 -j ACCEPT\n"+
		// Replies to the NAT's own untracked connections, as narrowly as
		// they allow: TCP without SYN to its ephemeral ports that one of its
		// sockets owns, UDP from the two link-local services it uses, and
		// rate-limited ICMP errors.
		"-A NATPAIR_INPUT -d 10.0.1.10 -p tcp ! --syn --dport 32768:60999 -m conntrack --ctstate UNTRACKED -m socket -j ACCEPT\n"+
		"-A NATPAIR_INPUT -s 169.254.169.123/32 -d 10.0.1.10 -p udp --sport 123 --dport 32768:60999 -m conntrack --ctstate UNTRACKED -j ACCEPT\n"+
		"-A NATPAIR_INPUT -s 169.254.169.253/32 -d 10.0.1.10 -p udp --sport 53 --dport 32768:60999 -m conntrack --ctstate UNTRACKED -j ACCEPT\n"+
		"-A NATPAIR_INPUT -d 10.0.1.10 -p icmp --icmp-type fragmentation-needed -m limit --limit 50/second --limit-burst 100 -j ACCEPT\n"+
		"-A NATPAIR_INPUT -d 10.0.1.10 -p icmp --icmp-type host-unreachable -m limit --limit 50/second --limit-burst 100 -j ACCEPT\n"+
		"-A NATPAIR_INPUT -d 10.0.1.10 -p icmp --icmp-type port-unreachable -m limit --limit 50/second --limit-burst 100 -j ACCEPT\n"+
		"-A NATPAIR_INPUT -d 10.0.1.10 -p icmp --icmp-type time-exceeded -m limit --limit 50/second --limit-burst 100 -j ACCEPT\n"+
		// TCP to the shared address, on a worker port, for a connection the
		// NAT doesn't know gets a reset, so a remote server learns at once
		// that a connection is gone. The resets are limited for each remote
		// address. Everything else from outside the VPC gets no answer.
		"-A NATPAIR_INPUT -d 10.0.1.100/32 -p tcp ! --syn --dport 1024:60999 -m conntrack --ctstate INVALID "+
		"-m hashlimit --hashlimit-upto 10/second --hashlimit-burst 50 --hashlimit-mode srcip --hashlimit-name natpair_reset "+
		"--hashlimit-htable-size 4096 --hashlimit-htable-max 65536 --hashlimit-htable-expire 60000 -j REJECT --reject-with tcp-reset\n"+
		"-A NATPAIR_INPUT -j DROP\nCOMMIT\n", log.inputs[0])
	assert.Contains(t, log.commands, "iptables -w 1 -t filter -C INPUT -j NATPAIR_INPUT")
	assert.Less(t, slices.Index(log.commands, "modprobe nf_conntrack"), conntrackSettings)
	// The NAT's own connections bypass the connection table: traffic within
	// the host, TCP on its ephemeral ports, UDP between those ports and the VPC, the peer's copies
	// and the two link-local services. The firewall that accepts their
	// replies comes first.
	assert.Equal(t, "*raw\n:NATPAIR_UNTRACK_OUT - [0:0]\n:NATPAIR_UNTRACK_IN - [0:0]\n"+
		"-F NATPAIR_UNTRACK_OUT\n-F NATPAIR_UNTRACK_IN\n"+
		"-A NATPAIR_UNTRACK_OUT -o lo -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_IN -i lo -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_OUT -s 10.0.1.10 -p tcp --sport 32768:60999 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_IN -d 10.0.1.10 -p tcp --dport 32768:60999 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_OUT -s 10.0.1.10 -d 10.0.0.0/16 -p udp --sport 32768:60999 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_IN -d 10.0.1.10 -s 10.0.0.0/16 -p udp --dport 32768:60999 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_IN -d 10.0.1.10 -s 10.0.1.11/32 -p udp --dport 3780 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_OUT -s 10.0.1.10 -d 169.254.169.123/32 -p udp --sport 32768:60999 --dport 123 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_IN -d 10.0.1.10 -s 169.254.169.123/32 -p udp --sport 123 --dport 32768:60999 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_OUT -s 10.0.1.10 -d 169.254.169.253/32 -p udp --sport 32768:60999 --dport 53 -j CT --notrack\n"+
		"-A NATPAIR_UNTRACK_IN -d 10.0.1.10 -s 169.254.169.253/32 -p udp --sport 53 --dport 32768:60999 -j CT --notrack\nCOMMIT\n", log.inputs[1])
	assert.Contains(t, log.commands, "iptables -w 1 -t raw -C OUTPUT -j NATPAIR_UNTRACK_OUT")
	assert.Contains(t, log.commands, "iptables -w 1 -t raw -C PREROUTING -j NATPAIR_UNTRACK_IN")
	// The NAT's own sockets never pick the canary's ports.
	require.Contains(t, log.commands, "sysctl -qw net.ipv4.ip_local_port_range=32768 60999")
	assert.Less(t, slices.Index(log.commands, "sysctl -qw net.ipv4.ip_local_port_range=32768 60999"), restores[1])
}

func TestReadConnectionTable(t *testing.T) {
	newNetwork := func(responses map[string]string, fail map[string]error) *network.Network {
		log := &commandLog{responses: responses, fail: fail}
		return network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner())
	}
	sizes := "sysctl -n net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max"
	{
		// The drop counter is summed over CPUs, without early drops, which
		// made room.
		n := newNetwork(map[string]string{
			sizes: "262133\n262144",
			"conntrack -S": "cpu=0   \tfound=0 invalid=3 insert=0 insert_failed=1 drop=12 early_drop=40 error=0 search_restart=0 \n" +
				"cpu=1   \tfound=0 invalid=0 insert=0 insert_failed=0 drop=5 early_drop=7 error=0 search_restart=2 clash_resolve=0 chaintoolong=0",
		}, nil)
		table, err := n.ReadConnectionTable(t.Context())
		require.NoError(t, err)
		assert.Equal(t, network.ConnectionTable{Connections: 262133, Max: 262144, Drops: 17}, table)
	}
	{
		// Output without a drop counter is an error, not zero drops.
		n := newNetwork(map[string]string{sizes: "10\n262144", "conntrack -S": "cpu=0 found=0 invalid=0"}, nil)
		_, err := n.ReadConnectionTable(t.Context())
		assert.EqualError(t, err, `no drop counter in the connection table's statistics "cpu=0 found=0 invalid=0"`)
	}
	{
		n := newNetwork(map[string]string{sizes: "10\n262144"}, map[string]error{"conntrack -S": errors.New("conntrack failed: exit status 1")})
		_, err := n.ReadConnectionTable(t.Context())
		assert.EqualError(t, err, "conntrack failed: exit status 1")
	}
}

func TestReadLoad(t *testing.T) {
	// writeLoad writes a /proc/stat and a /sys/class/net, with ens5 backed by
	// a device and lo not, and points ReadLoad at them.
	writeLoad := func(t *testing.T, stat string) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600))
		for name, drops := range map[string][3]string{"ens5": {"40", "2", "1"}, "lo": {"500", "0", "0"}} {
			statistics := filepath.Join(dir, "net", name, "statistics")
			require.NoError(t, os.MkdirAll(statistics, 0o700))
			for i, counter := range []string{"rx_dropped", "rx_missed_errors", "rx_over_errors"} {
				require.NoError(t, os.WriteFile(filepath.Join(statistics, counter), []byte(drops[i]+"\n"), 0o600))
			}
		}
		require.NoError(t, os.Mkdir(filepath.Join(dir, "net", "ens5", "device"), 0o700))
		t.Cleanup(network.UseLoadFiles(filepath.Join(dir, "stat"), filepath.Join(dir, "net")))
	}
	n := network.New(testConfig(t), nil, &mocks.FakeRunner{})
	{
		// Each CPU's busy time is all but idle and I/O wait, and only
		// interfaces backed by a device count their drops
		writeLoad(t, "cpu  30 0 20 900 10 0 40 5 7 0\n"+
			"cpu0 10 0 5 100 4 0 30 1 7 0\n"+
			"cpu1 20 0 15 800 6 0 10 4 0 0\n"+
			"intr 12345 0 0\nctxt 999\n")
		load, err := n.ReadLoad(t.Context())
		require.NoError(t, err)
		assert.Equal(t, network.Load{CPUs: []network.CPUTime{{Busy: 46, Total: 150}, {Busy: 49, Total: 855}}, RxDrops: 43}, load)
	}
	{
		writeLoad(t, "cpu  1 2 3 4 5 6 7 8 0 0\nintr 1\n")
		_, err := n.ReadLoad(t.Context())
		assert.ErrorContains(t, err, "no per-CPU times in")
	}
	{
		writeLoad(t, "cpu0 1 2 x 4 5 6 7 8 0 0\n")
		_, err := n.ReadLoad(t.Context())
		assert.ErrorContains(t, err, `failed to parse CPU times "cpu0 1 2 x 4 5 6 7 8 0 0"`)
	}
}

func TestClaimShared(t *testing.T) {
	{
		log := &commandLog{}
		n := network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner())
		require.NoError(t, n.ClaimShared(t.Context(), "02:FF:CB:C7:B2:EB"))
		// networkd reads the file as an unprivileged user.
		assert.Equal(t, []string{"install -m 0644 /dev/stdin /etc/systemd/network/10-natpair-shared.network", "networkctl reload"}, log.commands)
		require.Len(t, log.inputs, 1)
		// Only the shared ENI matches, never the primary interface.
		assert.Contains(t, log.inputs[0], "[Match]\nMACAddress=02:ff:cb:c7:b2:eb\n")
		assert.Contains(t, log.inputs[0], "[Link]\nUnmanaged=yes\n")
	}
	{
		log := &commandLog{}
		n := network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner())
		assert.ErrorContains(t, n.ClaimShared(t.Context(), ""), `invalid shared ENI MAC ""`)
		assert.Empty(t, log.commands)
	}
}

func TestDropStale(t *testing.T) {
	{
		// Only entries translated to the shared address are deleted, so the
		// NAT's own connections survive even when the protected CIDRs are the
		// whole VPC and hold its own address. None to delete isn't an error.
		cfg := testConfig(t)
		cfg.ProtectedCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}
		log := &commandLog{fail: map[string]error{
			"conntrack -D --reply-dst 10.0.1.100": errors.New("conntrack failed: exit status 1: conntrack v1.4.6 (conntrack-tools): 0 flow entries have been deleted."),
		}}
		n := network.New(cfg, &mocks.FakeNetworkFence{}, log.runner())
		require.NoError(t, n.DropStale(t.Context()))
		assert.Equal(t, []string{"conntrack -D --reply-dst 10.0.1.100"}, log.commands)
	}
	{
		// Any other failure is reported
		log := &commandLog{fail: map[string]error{"conntrack -D --reply-dst 10.0.1.100": errors.New("conntrack failed: exit status 1: operation not permitted")}}
		n := network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner())
		assert.EqualError(t, n.DropStale(t.Context()), "failed to drop out-of-date connections to 10.0.1.100: conntrack failed: exit status 1: operation not permitted")
	}
}

func TestSharedPorts(t *testing.T) {
	// SharedPorts is the size of the port range the first SNAT rule for TCP
	// gives worker connections. Without a range, the kernel picks from 1024
	// to 65535 for source ports of 1024 or more.
	log := &commandLog{}
	require.NoError(t, network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner()).PrepareNetwork(t.Context()))
	require.Len(t, log.inputs, 1)
	rule := regexp.MustCompile(`(?m)^-A NATPAIR_SNAT -s 10\.0\.16\.0/20 (?:-p tcp )?-j SNAT --to-source 10\.0\.1\.100(?::(\d+)-(\d+))?$`).FindStringSubmatch(log.inputs[0])
	require.NotNil(t, rule, log.inputs[0])
	low, high := 1024, 65535
	if rule[1] != "" {
		low, _ = strconv.Atoi(rule[1])
		high, _ = strconv.Atoi(rule[2])
	}
	assert.Equal(t, high-low+1, network.SharedPorts, rule[0])
}

func TestPrepareNetwork(t *testing.T) {
	log := &commandLog{}
	require.NoError(t, network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner()).PrepareNetwork(t.Context()))
	require.Len(t, log.inputs, 1)
	assert.Equal(t, "*nat\n:NATPAIR_SNAT - [0:0]\n-F NATPAIR_SNAT\n"+
		// The NAT's own connections keep their own address.
		"-A NATPAIR_SNAT -m addrtype --src-type LOCAL -j RETURN\n"+
		// Workers and the shared canary leave with the shared ENI's IP, and
		// their TCP with ports in the worker range, the only ones that get a
		// reset for an unknown connection.
		"-A NATPAIR_SNAT -s 10.0.16.0/20 -p tcp -j SNAT --to-source 10.0.1.100:1024-60999\n"+
		"-A NATPAIR_SNAT -s 10.0.16.0/20 -j SNAT --to-source 10.0.1.100\n"+
		"-A NATPAIR_SNAT -s 10.0.32.0/20 -p tcp -j SNAT --to-source 10.0.1.100:1024-60999\n"+
		"-A NATPAIR_SNAT -s 10.0.32.0/20 -j SNAT --to-source 10.0.1.100\n"+
		"-A NATPAIR_SNAT -s 198.18.0.6/32 -p tcp -j SNAT --to-source 10.0.1.100:1024-60999\n"+
		"-A NATPAIR_SNAT -s 198.18.0.6/32 -j SNAT --to-source 10.0.1.100\n"+
		// The own canary leaves through this NAT's own interface and IP, on
		// ports the NAT's own sockets never use.
		"-A NATPAIR_SNAT -s 198.18.0.2/32 -o ens5 -p tcp -j SNAT --to-source 10.0.1.10:61000-65535\n"+
		"-A NATPAIR_SNAT -s 198.18.0.2/32 -o ens5 -p udp -j SNAT --to-source 10.0.1.10:61000-65535\n"+
		"-A NATPAIR_SNAT -s 198.18.0.2/32 -o ens5 -j SNAT --to-source 10.0.1.10\n"+
		// The chain is the only POSTROUTING rule.
		"-F POSTROUTING\n-A POSTROUTING -j NATPAIR_SNAT\nCOMMIT\n", log.inputs[0])
	// Only the missing routing rule is added.
	assert.NotContains(t, log.commands, "ip rule add from 10.0.16.0/20 lookup 7001 priority 7001")
	assert.NotContains(t, log.commands, "ip rule add from 198.18.0.6/32 lookup 7001 priority 7001")
	assert.Contains(t, log.commands, "ip rule add from 10.0.32.0/20 lookup 7001 priority 7001")
	// The NAT's own traffic from the shared address uses the shared table, and
	// the rest of its own traffic the main table, both ahead of the shared rules.
	shared := slices.Index(log.commands, "ip rule add from 10.0.1.100 lookup 7001 priority 6999")
	local := slices.Index(log.commands, "ip rule add iif lo lookup main priority 7000")
	require.GreaterOrEqual(t, shared, 0)
	assert.Less(t, shared, local)
	assert.Less(t, local, slices.Index(log.commands, "ip rule add from 10.0.32.0/20 lookup 7001 priority 7001"))
	assert.Contains(t, log.commands, "iptables -w 1 -t filter -C FORWARD -s 10.0.16.0/20 -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT")
	// Worker packets from unknown connections are reset, not dropped in silence.
	assert.Contains(t, log.commands, "iptables -w 1 -t filter -C FORWARD -s 10.0.32.0/20 -p tcp -m conntrack --ctstate INVALID -j REJECT --reject-with tcp-reset")
	// conntrackd's copies to the peer leave through the own interface from
	// the own address, never through the shared ENI. Every takeover sets the
	// route again, in case the kernel dropped it since boot.
	assert.Contains(t, log.commands, "ip route replace 10.0.1.11/32 dev ens5 src 10.0.1.10")
	{
		// The route only keeps the copies from fragmenting, and the daemon's
		// 5 s check sets it again, so failing to set it doesn't stop a takeover
		// or skip the forwarding rules
		log := &commandLog{fail: map[string]error{"ip route replace 10.0.1.11/32 dev ens5 src 10.0.1.10": errors.New("Error: Invalid prefsrc address.")}}
		require.NoError(t, network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner()).PrepareNetwork(t.Context()))
		assert.Contains(t, log.commands, "ip route replace 10.0.1.11/32 dev ens5 src 10.0.1.10")
		assert.Contains(t, log.commands, "iptables -w 1 -t filter -C FORWARD -s 10.0.32.0/20 -p tcp -m conntrack --ctstate INVALID -j REJECT --reject-with tcp-reset")
	}
}

func TestActivateShared(t *testing.T) {
	{
		cfg := testConfig(t)
		log := &commandLog{}
		n := network.New(cfg, &mocks.FakeNetworkFence{}, log.runner())
		require.NoError(t, n.ActivateShared(t.Context(), "02:00:00:00:00:01"))
		assert.Contains(t, log.commands, "ip addr replace 10.0.1.100/24 dev ens6")
		// The VPC router is always the subnet's first address.
		assert.Contains(t, log.commands, "ip route replace default via 10.0.1.1 dev ens6 table 7001")
	}
	{
		n := network.New(testConfig(t), &mocks.FakeNetworkFence{}, (&commandLog{}).runner())
		assert.ErrorContains(t, n.ActivateShared(t.Context(), "not-a-mac"), `invalid shared ENI MAC "not-a-mac"`)
	}
	{
		// A failed step is returned
		log := &commandLog{fail: map[string]error{"ip link set ens6 up": errors.New("no such device")}}
		n := network.New(testConfig(t), &mocks.FakeNetworkFence{}, log.runner())
		assert.ErrorContains(t, n.ActivateShared(t.Context(), sharedMAC), "no such device")
	}
}

func TestActivateSharedShapesUploads(t *testing.T) {
	shaper := []string{
		"tc qdisc replace dev ens6 root handle 1: tbf rate 4750mbit burst 1048576 latency 50ms",
		"tc qdisc replace dev ens6 parent 1:1 handle 10: fq_codel",
		"tc filter replace dev ens6 parent 10: protocol all prio 1 handle 1 flow hash keys nfct-src divisor 1024",
	}
	tcCommands := func(log *commandLog) []string {
		return slices.DeleteFunc(slices.Clone(log.commands), func(c string) bool { return !strings.HasPrefix(c, "tc ") })
	}
	{
		// The shaper goes on by default after the address and route, at the computed rate
		cfg := testConfig(t)
		cfg.Instance.Bandwidth = instance.Bandwidth{BaselineMbps: 6250, VCPUs: 2}
		log := &commandLog{}
		require.NoError(t, network.New(cfg, &mocks.FakeNetworkFence{}, log.runner()).ActivateShared(t.Context(), sharedMAC))
		assert.Equal(t, shaper, tcCommands(log))
		assert.Equal(t, "ip route replace default via 10.0.1.1 dev ens6 table 7001", log.commands[len(log.commands)-4])
	}
	{
		// A bucket of 1.5 ms at the rate once that is over 1 MiB
		cfg := testConfig(t)
		cfg.Shaping = &config.Shaping{RateMbps: 47500}
		log := &commandLog{}
		require.NoError(t, network.New(cfg, &mocks.FakeNetworkFence{}, log.runner()).ActivateShared(t.Context(), sharedMAC))
		assert.Equal(t, "tc qdisc replace dev ens6 root handle 1: tbf rate 47500mbit burst 8906250 latency 50ms", tcCommands(log)[0])
	}
	{
		// With shaping disabled, or without the instance type's bandwidth, the
		// shared ENI keeps the kernel's default queues
		cfg := testConfig(t)
		log := &commandLog{}
		require.NoError(t, network.New(cfg, &mocks.FakeNetworkFence{}, log.runner()).ActivateShared(t.Context(), sharedMAC))
		cfg.Shaping = &config.Shaping{Enabled: new(false)}
		cfg.Instance.Bandwidth = instance.Bandwidth{BaselineMbps: 6250, VCPUs: 2}
		require.NoError(t, network.New(cfg, &mocks.FakeNetworkFence{}, log.runner()).ActivateShared(t.Context(), sharedMAC))
		assert.Empty(t, tcCommands(log))
	}
	{
		// A failed step removes the half-built shaper, and the takeover goes on
		cfg := testConfig(t)
		cfg.Shaping = &config.Shaping{RateMbps: 4750}
		log := &commandLog{fail: map[string]error{shaper[2]: errors.New("Unknown filter \"flow\", hence option \"hash\" is unparsable")}}
		require.NoError(t, network.New(cfg, &mocks.FakeNetworkFence{}, log.runner()).ActivateShared(t.Context(), sharedMAC))
		assert.Equal(t, append(slices.Clone(shaper), "tc qdisc del dev ens6 root"), tcCommands(log))
	}
}

func TestEnsureForwarding(t *testing.T) {
	{
		log := &commandLog{}
		runner := log.runner()
		runner.RunReturnsOnCall(0, "0", nil)
		runner.RunReturnsOnCall(1, "", nil)
		restored, err := network.New(testConfig(t), &mocks.FakeNetworkFence{}, runner).EnsureForwarding(t.Context())
		require.NoError(t, err)
		assert.True(t, restored)
		_, _, name, args := runner.RunArgsForCall(1)
		assert.Equal(t, "sysctl -qw net.ipv4.ip_forward=1", strings.Join(append([]string{name}, args...), " "))
	}
	{
		runner := (&commandLog{}).runner()
		runner.RunReturns("1", nil)
		restored, err := network.New(testConfig(t), &mocks.FakeNetworkFence{}, runner).EnsureForwarding(t.Context())
		require.NoError(t, err)
		assert.False(t, restored)
		assert.Equal(t, 1, runner.RunCallCount())
	}
}
