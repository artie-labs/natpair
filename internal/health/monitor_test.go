package health_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/artie-labs/natpair/internal/conntrackd"
	"github.com/artie-labs/natpair/internal/controller"
	"github.com/artie-labs/natpair/internal/health"
	"github.com/artie-labs/natpair/internal/mocks"
	"github.com/artie-labs/natpair/internal/network"
	"github.com/artie-labs/natpair/internal/probe"
)

type fakeClock struct {
	now time.Duration
}

func (c *fakeClock) Now() time.Duration {
	return c.now
}

type fixture struct {
	monitor   *health.Monitor
	prober    *mocks.FakeProber
	conntrack *mocks.FakeConntrack
	table     *mocks.FakeConnectionTable
	load      *mocks.FakeLoadMeter
	reports   *mocks.FakeReports
	clock     *fakeClock
	serving   bool
	inhibited bool
	session   uint64
	// peer is what the fake board returns. nil means no fresh report.
	peer *health.Report
	// tracked and copied are this NAT's cache sizes in conntrackd's stats.
	// While arriving, each read of the stats counts one more copy added.
	tracked, copied, added int
	arriving               bool
	// portsUsed is the busiest destination's share of the shared ports.
	portsUsed float64
	// statsErr, if set, is what reading the stats fails with.
	statsErr error
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{
		prober:    &mocks.FakeProber{},
		conntrack: &mocks.FakeConntrack{},
		table:     &mocks.FakeConnectionTable{},
		load:      &mocks.FakeLoadMeter{},
		reports:   &mocks.FakeReports{},
		clock:     &fakeClock{now: 100 * time.Second},
		arriving:  true,
	}
	f.prober.UploadReturns(probe.Flow{}, nil)
	f.conntrack.StatsCalls(func(context.Context) (string, error) {
		if f.statsErr != nil {
			return "", f.statsErr
		}
		if f.arriving {
			f.added++
		}
		return stats(f.tracked, f.copied, f.added), nil
	})
	f.table.ReadConnectionTableReturns(network.ConnectionTable{Connections: 1200, Max: 262144}, nil)
	// Loaded by default, so a congested path counts as congested.
	f.loadReadings(95, 0)
	f.reports.ReadCalls(func(context.Context) (*health.Report, error) {
		return f.peer, nil
	})
	f.monitor = health.New(health.Config{
		Probe:        probe.Target{URL: "https://probe.example.invalid/nat", Namespace: "nat-own"},
		ServingProbe: probe.Target{URL: "https://probe.example.invalid/nat", Namespace: "nat-shared"},
		Release:      "v0.2.0",
	}, health.Dependencies{
		Prober:          f.prober,
		Conntrack:       f.conntrack,
		Table:           f.table,
		Load:            f.load,
		Reports:         f.reports,
		Serving:         func() bool { return f.serving },
		Inhibited:       func() bool { return f.inhibited },
		Session:         func() uint64 { return f.session },
		SharedPortsUsed: func() float64 { return f.portsUsed },
		Now:             f.clock.Now,
	})
	return f
}

// loadReadings makes each reading of the load show, since the last one,
// the busiest of two CPUs busy for busiestPercent of the time, the other
// for 5%, and dropped more packets dropped on receive.
func (f *fixture) loadReadings(busiestPercent int, dropped uint64) {
	var load network.Load
	f.load.ReadLoadCalls(func(context.Context) (network.Load, error) {
		next := network.Load{CPUs: []network.CPUTime{{Busy: uint64(busiestPercent), Total: 100}, {Busy: 5, Total: 100}}, RxDrops: dropped}
		if load.CPUs != nil {
			for i := range next.CPUs {
				next.CPUs[i].Busy += load.CPUs[i].Busy
				next.CPUs[i].Total += load.CPUs[i].Total
			}
			next.RxDrops += load.RxDrops
		}
		load = next
		return load, nil
	})
}

// rounds runs count rounds, advancing the clock by the round interval after
// each, like Run. A pass over conntrackd's caches that a round starts
// finishes before the next round.
func (f *fixture) rounds(t *testing.T, count int) health.Report {
	var report health.Report
	for range count {
		report = f.monitor.Round(t.Context())
		health.WaitForScans(f.monitor)
		if f.serving {
			f.clock.now += health.ServingInterval
		} else {
			f.clock.now += health.StandbyInterval
		}
	}
	return report
}

func TestRoundForwarding(t *testing.T) {
	{
		// A dead peer does not stop this NAT from serving new connections
		f := newFixture(t)
		report := f.rounds(t, 2)
		assert.True(t, report.PathHealthy)
		assert.True(t, report.CanForward)
		assert.False(t, report.Ready)
		assert.False(t, report.PeerReady)
		assert.True(t, report.CanTakeover)
	}
	{
		// One healthy round is not enough
		f := newFixture(t)
		assert.False(t, f.rounds(t, 1).CanForward)
	}
	{
		// conntrackd isn't needed to forward, but without its copies the NAT is not ready for maintenance
		f := newFixture(t)
		f.conntrack.StatsReturns("", errors.New("no control socket"))
		report := f.rounds(t, 2)
		assert.True(t, report.CanForward)
		assert.True(t, report.CanTakeover)
		assert.False(t, report.Ready)
	}
	{
		// A failed upload resets the success count and counts failures. The NAT
		// can still forward, but only unproven.
		f := newFixture(t)
		f.rounds(t, 2)
		f.prober.UploadReturnsOnCall(2, probe.Flow{}, errors.New("timeout"))
		report := f.rounds(t, 1)
		assert.False(t, report.PathHealthy)
		assert.False(t, report.CanForward)
		assert.True(t, report.CanForwardUnverified)
		assert.Equal(t, 1, report.ConsecutiveFailures)
	}
	{
		// Without conntrackd or a provable path, a NAT can still take over as a last resort
		f := newFixture(t)
		f.prober.UploadReturns(probe.Flow{}, errors.New("timeout"))
		f.conntrack.StatsReturns("", errors.New("no control socket"))
		assert.True(t, f.rounds(t, 2).CanForwardUnverified)
	}
}

// tableReadings makes each reading of the connection table show it holding
// connections of max, with dropped more packets dropped than the last.
func (f *fixture) tableReadings(connections, max int, dropped uint64) {
	var drops uint64
	f.table.ReadConnectionTableCalls(func(context.Context) (network.ConnectionTable, error) {
		drops += dropped
		return network.ConnectionTable{Connections: connections, Max: max, Drops: drops}, nil
	})
}

func TestRoundFullConnectionTable(t *testing.T) {
	// newOwner returns an owner that has run a healthy round, whose uploads
	// now fail, and whose standby proved its own path meanwhile.
	newOwner := func(t *testing.T) *fixture {
		f := newFixture(t)
		f.serving = true
		f.rounds(t, 1)
		f.peer = &health.Report{CanTakeover: true, ProvenWhilePeerFailing: true}
		f.prober.UploadReturns(probe.Flow{}, errors.New("dial tcp 192.0.2.1:443: i/o timeout"))
		return f
	}
	{
		// The kernel drops new connections because the table is full, as on
		// AWS at 262,133 of 262,144. The peer would take over the same copied
		// table, so the owner doesn't step down.
		f := newOwner(t)
		f.tableReadings(262133, 262144, 40)
		report := f.rounds(t, 5)
		assert.False(t, report.PathHealthy)
		assert.Zero(t, report.ConsecutiveFailures)
		assert.False(t, controller.ShouldDemote(report))
		// Once the table has room again, failures count again, and full
		// rounds didn't reset the count.
		f.tableReadings(1200, 262144, 0)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
		f.tableReadings(262133, 262144, 40)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
		f.tableReadings(1200, 262144, 0)
		assert.True(t, controller.ShouldDemote(f.rounds(t, 1)))
	}
	{
		// One failure, an hour of full table, then one more failure aren't two
		// in a row
		f := newOwner(t)
		f.tableReadings(1200, 262144, 0)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
		f.tableReadings(262133, 262144, 40)
		assert.Zero(t, f.rounds(t, 3600).ConsecutiveFailures)
		f.tableReadings(1200, 262144, 0)
		report := f.rounds(t, 1)
		assert.Equal(t, 1, report.ConsecutiveFailures)
		assert.False(t, controller.ShouldDemote(report))
	}
	{
		// Two full rounds between failures still leave them in a row, and a
		// third ends the run
		f := newOwner(t)
		f.tableReadings(1200, 262144, 0)
		f.rounds(t, 1)
		f.tableReadings(262133, 262144, 40)
		assert.Equal(t, 1, f.rounds(t, 2).ConsecutiveFailures)
		f.tableReadings(1200, 262144, 0)
		assert.True(t, controller.ShouldDemote(f.rounds(t, 1)))
		f.tableReadings(262133, 262144, 40)
		assert.Equal(t, 2, f.rounds(t, 2).ConsecutiveFailures)
		assert.Zero(t, f.rounds(t, 1).ConsecutiveFailures)
	}
	{
		// A standby whose table fills while it takes over marks the failure as
		// the table's, so the takeover doesn't fail for it
		f := newFixture(t)
		f.rounds(t, 2)
		f.prober.UploadReturns(probe.Flow{}, errors.New("dial tcp 192.0.2.1:443: i/o timeout"))
		f.tableReadings(262133, 262144, 40)
		report := f.rounds(t, 1)
		assert.False(t, report.PathHealthy)
		assert.True(t, report.TableFull)
		assert.True(t, report.CanForward)
		// A failure the table doesn't explain is the path's
		f.tableReadings(1200, 262144, 0)
		assert.False(t, f.rounds(t, 1).TableFull)
	}
	{
		// Exactly 90% full counts as full
		f := newOwner(t)
		f.tableReadings(900, 1000, 1)
		assert.Zero(t, f.rounds(t, 3).ConsecutiveFailures)
	}
	{
		// Drops below 90% have another cause, so the failure is the path's
		f := newOwner(t)
		f.tableReadings(899, 1000, 1)
		assert.True(t, controller.ShouldDemote(f.rounds(t, 2)))
	}
	{
		// A table at its limit that still finds room drops nothing, so the
		// failure is the path's
		f := newOwner(t)
		f.tableReadings(262144, 262144, 0)
		assert.True(t, controller.ShouldDemote(f.rounds(t, 2)))
	}
	{
		// The first reading has nothing to compare its drops with
		f := newFixture(t)
		f.prober.UploadReturns(probe.Flow{}, errors.New("timeout"))
		f.tableReadings(262133, 262144, 40)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
	}
	{
		// One failed reading doesn't blind the next one: drops count from the
		// last good reading
		f := newOwner(t)
		var drops uint64
		f.table.ReadConnectionTableCalls(func(context.Context) (network.ConnectionTable, error) {
			drops += 40
			if f.table.ReadConnectionTableCallCount() == 3 {
				return network.ConnectionTable{}, errors.New("conntrack timed out")
			}
			return network.ConnectionTable{Connections: 262133, Max: 262144, Drops: drops}, nil
		})
		assert.Zero(t, f.rounds(t, 1).ConsecutiveFailures)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
		report := f.rounds(t, 1)
		assert.True(t, report.TableFull)
		assert.False(t, controller.ShouldDemote(report))
	}
	{
		// Without a reading, a failure counts as before
		f := newOwner(t)
		f.table.ReadConnectionTableReturns(network.ConnectionTable{}, errors.New("conntrack failed"))
		assert.True(t, controller.ShouldDemote(f.rounds(t, 2)))
	}
	{
		// A healthy round with a full table is still healthy
		f := newFixture(t)
		f.serving = true
		f.tableReadings(262133, 262144, 40)
		report := f.rounds(t, 2)
		assert.True(t, report.PathHealthy)
		assert.True(t, report.CanForward)
	}
}

// errTimeout is how a lost upload fails: it runs out of time.
var errTimeout = fmt.Errorf("%w: failed to send probe upload: read tcp4 198.18.0.6:35237->192.0.2.1:443: i/o timeout", probe.ErrTimeout)

func TestRoundCongestedPath(t *testing.T) {
	// newOwner returns an owner that has run a healthy round, whose uploads
	// now time out, and whose standby proved its own path meanwhile.
	newOwner := func(t *testing.T) *fixture {
		f := newFixture(t)
		f.serving = true
		f.rounds(t, 1)
		f.peer = &health.Report{CanTakeover: true, ProvenWhilePeerFailing: true}
		f.prober.UploadReturns(probe.Flow{}, errTimeout)
		return f
	}
	{
		// Some handshakes complete, as on AWS when forwarding lost 87% of
		// pings, so the path is alive and the owner keeps serving.
		f := newOwner(t)
		f.prober.HandshakesReturns(5, nil)
		report := f.rounds(t, 30)
		assert.True(t, report.Congested)
		assert.False(t, report.PathHealthy)
		assert.Zero(t, report.ConsecutiveFailures)
		assert.False(t, controller.ShouldDemote(report))
	}
	{
		// No upload passes while congested, so an owner that could take over
		// stops offering to, and the standby's updater doesn't reboot the
		// only NAT that could
		f := newFixture(t)
		f.serving = true
		f.peer = &health.Report{CanTakeover: true}
		require.True(t, f.rounds(t, 5).CanTakeover)
		f.prober.UploadReturns(probe.Flow{}, errTimeout)
		f.prober.HandshakesReturns(5, nil)
		report := f.rounds(t, 1)
		assert.True(t, report.Congested)
		assert.False(t, report.CanTakeover)
		_, target, attempts := f.prober.HandshakesArgsForCall(0)
		assert.Equal(t, "nat-shared", target.Namespace)
		assert.Equal(t, 40, attempts)
	}
	{
		// The report is as old as the end of the round, after the
		// handshakes, so a slow check doesn't make it look stale
		f := newOwner(t)
		f.prober.HandshakesCalls(func(context.Context, probe.Target, int) (int, error) {
			f.clock.now += health.StaleAfter(health.ServingInterval)
			return 5, nil
		})
		f.rounds(t, 1)
		assert.False(t, f.monitor.Latest().Stale)
	}
	{
		// No handshake completes, so the path is dead
		f := newOwner(t)
		f.prober.HandshakesReturns(0, nil)
		report := f.rounds(t, 2)
		assert.False(t, report.Congested)
		assert.True(t, controller.ShouldDemote(report))
	}
	{
		// Every handshake completes, so small packets get through without
		// loss, and the upload failed for another reason, such as a path
		// that drops full-size packets
		f := newOwner(t)
		f.prober.HandshakesReturns(40, nil)
		assert.True(t, controller.ShouldDemote(f.rounds(t, 2)))
	}
	{
		// A congested round ends a run of failures, so a dead round on each
		// side of it doesn't demote
		f := newOwner(t)
		f.prober.HandshakesReturnsOnCall(0, 0, nil)
		f.prober.HandshakesReturnsOnCall(1, 5, nil)
		f.prober.HandshakesReturnsOnCall(2, 0, nil)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
		assert.Zero(t, f.rounds(t, 1).ConsecutiveFailures)
		report := f.rounds(t, 1)
		assert.Equal(t, 1, report.ConsecutiveFailures)
		assert.False(t, controller.ShouldDemote(report))
	}
	{
		// Without an answer from the check, the failure counts
		f := newOwner(t)
		f.prober.HandshakesReturns(0, errors.New(`failed to resolve probe receiver "probe.example.invalid": i/o timeout`))
		assert.True(t, controller.ShouldDemote(f.rounds(t, 2)))
	}
	{
		// A failure that came back over the path, such as a reply from the
		// wrong address, counts without a check
		f := newOwner(t)
		f.prober.UploadReturns(probe.Flow{}, errors.New("probe receiver saw source IP 192.0.2.7, expected 192.0.2.10"))
		f.prober.HandshakesReturns(5, nil)
		assert.True(t, controller.ShouldDemote(f.rounds(t, 2)))
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
	{
		// A healthy upload needs no check
		f := newFixture(t)
		f.serving = true
		assert.True(t, f.rounds(t, 3).CanForward)
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
	{
		// A standby's load doesn't move with the shared ENI, so its timeouts
		// count without a check
		f := newFixture(t)
		f.prober.UploadReturns(probe.Flow{}, errTimeout)
		f.prober.HandshakesReturns(5, nil)
		report := f.rounds(t, 2)
		assert.Equal(t, 2, report.ConsecutiveFailures)
		assert.False(t, report.CanForward)
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
	{
		// A full table excuses the round first, without a check
		f := newOwner(t)
		f.tableReadings(262133, 262144, 40)
		assert.Zero(t, f.rounds(t, 3).ConsecutiveFailures)
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
}

// roundsOf runs one serving round of each kind in kinds, in order: 'h'
// passes its upload, 'c' is congested, with 5 of 40 handshakes completing,
// and 'f' fails, with none completing. It returns the last report and
// whether any round reached the congestion limit.
func (f *fixture) roundsOf(t *testing.T, kinds string) (health.Report, bool) {
	var report health.Report
	var reached bool
	for _, kind := range kinds {
		switch kind {
		case 'h':
			f.prober.UploadReturns(probe.Flow{}, nil)
		case 'c':
			f.prober.UploadReturns(probe.Flow{}, errTimeout)
			f.prober.HandshakesReturns(5, nil)
		case 'f':
			f.prober.UploadReturns(probe.Flow{}, errTimeout)
			f.prober.HandshakesReturns(0, nil)
		}
		report = f.rounds(t, 1)
		reached = reached || report.CongestionLimit
	}
	return report, reached
}

func TestRoundLoad(t *testing.T) {
	// newOwner returns an owner that has run a healthy round, whose uploads
	// now time out while 5 of 40 handshakes complete, and whose standby
	// proved its own path meanwhile.
	newOwner := func(t *testing.T) *fixture {
		f := newFixture(t)
		f.serving = true
		f.rounds(t, 1)
		f.peer = &health.Report{CanTakeover: true, ProvenWhilePeerFailing: true}
		f.prober.UploadReturns(probe.Flow{}, errTimeout)
		f.prober.HandshakesReturns(5, nil)
		return f
	}
	{
		// An owner that isn't loaded counts a timed-out probe as a failure,
		// without the check, as on a host fault that loses most packets, so
		// it steps down as before
		f := newOwner(t)
		f.loadReadings(20, 0)
		report := f.rounds(t, 2)
		assert.False(t, report.Congested)
		assert.True(t, controller.ShouldDemote(report))
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
	{
		// The busiest CPU busy for 85% of the round is loaded
		f := newOwner(t)
		f.loadReadings(85, 0)
		assert.True(t, f.rounds(t, 1).Congested)
	}
	{
		// 84% isn't
		f := newOwner(t)
		f.loadReadings(84, 0)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
	}
	{
		// 100 packets dropped on receive over the round is loaded, even with
		// idle CPUs
		f := newOwner(t)
		f.loadReadings(10, 100)
		assert.True(t, f.rounds(t, 1).Congested)
	}
	{
		// 99 isn't
		f := newOwner(t)
		f.loadReadings(10, 99)
		assert.Equal(t, 1, f.rounds(t, 1).ConsecutiveFailures)
	}
	{
		// Without a reading of the load, the failure counts
		f := newOwner(t)
		f.load.ReadLoadReturns(network.Load{}, errors.New("failed to read CPU times: permission denied"))
		assert.True(t, controller.ShouldDemote(f.rounds(t, 2)))
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
	{
		// A standby's failures always count, so it doesn't read its load
		f := newFixture(t)
		f.prober.UploadReturns(probe.Flow{}, errTimeout)
		f.rounds(t, 2)
		assert.Zero(t, f.load.ReadLoadCallCount())
	}
}

func TestRoundCongestionWindow(t *testing.T) {
	// newOwner returns a NAT that just started serving, with 1 s rounds, so
	// the 10 minute congestion window holds 600.
	newOwner := func(t *testing.T) *fixture {
		f := newFixture(t)
		f.serving = true
		return f
	}
	// lossy is 20 rounds like those of an owner losing about 85% of its
	// packets: mostly congested, a failed round now and then, never two in
	// a row, and an upload that gets through.
	lossy := "ccccfcccchccccfccccc"
	{
		// 85% loss reaches the limit once the owner has served the whole
		// window, and not before
		f := newOwner(t)
		report, reached := f.roundsOf(t, strings.Repeat(lossy, 30))
		assert.False(t, reached)
		assert.Equal(t, 600, report.WindowRounds)
		assert.Equal(t, 570, report.WindowBadRounds)
		report, _ = f.roundsOf(t, "c")
		assert.True(t, report.CongestionLimit)
		assert.Equal(t, 600, report.WindowRounds)
	}
	{
		// One congested round a minute never reaches it
		f := newOwner(t)
		_, reached := f.roundsOf(t, strings.Repeat(strings.Repeat("h", 59)+"c", 30))
		assert.False(t, reached)
	}
	{
		// Nor does a burst every 30 s that leaves most rounds healthy
		f := newOwner(t)
		_, reached := f.roundsOf(t, strings.Repeat("ccfcc"+strings.Repeat("h", 25), 60))
		assert.False(t, reached)
	}
	{
		// A failed round every 30 s and a passing upload every 7 s don't
		// restart anything, so an owner whose rounds are mostly congested
		// still reaches it. Restarting at either would let bursts or a fault
		// that lets some uploads through keep a damaged owner.
		f := newOwner(t)
		var kinds strings.Builder
		for i := range 601 {
			switch {
			case i%30 == 29:
				kinds.WriteByte('f')
			case i%7 == 6:
				kinds.WriteByte('h')
			default:
				kinds.WriteByte('c')
			}
		}
		report, _ := f.roundsOf(t, kinds.String())
		assert.True(t, report.CongestionLimit)
	}
	{
		// Exactly half is enough
		f := newOwner(t)
		report, _ := f.roundsOf(t, strings.Repeat("hc", 300)+"h")
		assert.Equal(t, 300, report.WindowBadRounds)
		assert.True(t, report.CongestionLimit)
	}
	{
		// Standing by clears the window, so a NAT that serves again must
		// serve a whole window again
		f := newOwner(t)
		report, _ := f.roundsOf(t, strings.Repeat("c", 601))
		require.True(t, report.CongestionLimit)
		f.serving = false
		f.prober.UploadReturns(probe.Flow{}, nil)
		assert.False(t, f.rounds(t, 1).CongestionLimit)
		f.serving = true
		report, reached := f.roundsOf(t, strings.Repeat("c", 600))
		assert.False(t, reached)
		assert.Equal(t, 600, report.WindowBadRounds)
		report, _ = f.roundsOf(t, "c")
		assert.True(t, report.CongestionLimit)
	}
	{
		// So does a new ownership session, even if this NAT took the lease
		// back before it ran a round while standing by
		f := newOwner(t)
		report, _ := f.roundsOf(t, strings.Repeat("c", 601))
		require.True(t, report.CongestionLimit)
		f.session++
		report, _ = f.roundsOf(t, "c")
		assert.False(t, report.CongestionLimit)
		assert.Equal(t, 1, report.WindowRounds)
	}
}

func TestVerifyPath(t *testing.T) {
	target := probe.Target{URL: "https://probe.example.invalid/nat", Namespace: "nat-shared"}
	{
		// A passing upload verifies the path without a check
		f := newFixture(t)
		prober := f.prober
		require.NoError(t, health.VerifyPath(t.Context(), prober, f.load, target))
		assert.Zero(t, prober.HandshakesCallCount())
	}
	{
		// An upload that ran out of time while some handshakes complete
		// means the path is congested, as under a flood that follows the
		// shared Elastic IP, so it is verified
		f := newFixture(t)
		prober := f.prober
		prober.UploadReturns(probe.Flow{}, errTimeout)
		prober.HandshakesReturns(5, nil)
		require.NoError(t, health.VerifyPath(t.Context(), prober, f.load, target))
		_, checked, attempts := prober.HandshakesArgsForCall(0)
		assert.Equal(t, target, checked)
		assert.Equal(t, 40, attempts)
	}
	{
		// None completing means the path is dead
		f := newFixture(t)
		prober := f.prober
		prober.UploadReturns(probe.Flow{}, errTimeout)
		prober.HandshakesReturns(0, nil)
		err := health.VerifyPath(t.Context(), prober, f.load, target)
		assert.ErrorIs(t, err, probe.ErrTimeout)
		assert.ErrorContains(t, err, "0 of 40 handshakes completed")
	}
	{
		// All completing means lost packets don't explain the failure
		f := newFixture(t)
		prober := f.prober
		prober.UploadReturns(probe.Flow{}, errTimeout)
		prober.HandshakesReturns(40, nil)
		assert.ErrorIs(t, health.VerifyPath(t.Context(), prober, f.load, target), probe.ErrTimeout)
	}
	{
		// Without an answer from the check, the failure stands
		f := newFixture(t)
		prober := f.prober
		prober.UploadReturns(probe.Flow{}, errTimeout)
		prober.HandshakesReturns(0, errors.New("connection refused"))
		err := health.VerifyPath(t.Context(), prober, f.load, target)
		assert.ErrorIs(t, err, probe.ErrTimeout)
		assert.ErrorContains(t, err, "connection refused")
	}
	{
		// A failure that came back over the path, such as a reply from the
		// wrong address, fails without a check
		f := newFixture(t)
		prober := f.prober
		wrong := errors.New("probe receiver saw source IP 192.0.2.7, expected 192.0.2.10")
		prober.UploadReturns(probe.Flow{}, wrong)
		prober.HandshakesReturns(5, nil)
		assert.ErrorIs(t, health.VerifyPath(t.Context(), prober, f.load, target), wrong)
		assert.Zero(t, prober.HandshakesCallCount())
	}
	{
		// A NAT that isn't loaded fails without the check, as on a fault
		// that loses most packets on the shared path
		f := newFixture(t)
		f.loadReadings(20, 0)
		f.prober.UploadReturns(probe.Flow{}, errTimeout)
		f.prober.HandshakesReturns(5, nil)
		err := health.VerifyPath(t.Context(), f.prober, f.load, target)
		assert.ErrorIs(t, err, probe.ErrTimeout)
		assert.ErrorContains(t, err, "this NAT isn't loaded: busiest CPU 20%, 0 packets dropped on receive")
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
	{
		// Without a reading of the load, the failure stands
		f := newFixture(t)
		f.load.ReadLoadReturns(network.Load{}, errors.New("failed to read CPU times: permission denied"))
		f.prober.UploadReturns(probe.Flow{}, errTimeout)
		f.prober.HandshakesReturns(5, nil)
		err := health.VerifyPath(t.Context(), f.prober, f.load, target)
		assert.ErrorIs(t, err, probe.ErrTimeout)
		assert.ErrorContains(t, err, "permission denied")
		assert.Zero(t, f.prober.HandshakesCallCount())
	}
}

func TestRoundTakeoverEligibility(t *testing.T) {
	{
		// A NAT that can forward offers to take over, even without recent copies
		f := newFixture(t)
		report := f.rounds(t, 2)
		assert.True(t, report.CanForward)
		assert.False(t, report.Ready)
		assert.True(t, report.CanTakeover)
	}
	{
		// Maintenance or cooldown withdraws the offer
		f := newFixture(t)
		f.inhibited = true
		report := f.rounds(t, 2)
		assert.True(t, report.CanForward)
		assert.False(t, report.CanTakeover)
		assert.False(t, report.Ready)
	}
}

// stats returns `conntrackd -s` output with the given cache sizes and count
// of copies added, in conntrackd 1.4.7's format.
func stats(tracked, copied, added int) string {
	return fmt.Sprintf("cache internal:\ncurrent active connections:\t%12d\nconnections created:\t\t%12d\tfailed:\t%12d\n\n"+
		"cache external:\ncurrent active connections:\t%12d\nconnections created:\t\t%12d\tfailed:\t%12d\n", tracked, tracked, 0, copied, added, 0)
}

func TestRoundReplication(t *testing.T) {
	idle := conntrackd.Tuple{Src: netip.MustParseAddr("172.31.94.10"), Dst: netip.MustParseAddr("192.0.2.3"), SrcPort: 40002, DstPort: 5432}
	// standby returns a standby whose peer's oldest connection is idle, and
	// whose copy holds it if held.
	standby := func(t *testing.T, held bool) *fixture {
		f := newFixture(t)
		f.peer = &health.Report{Ready: true, CanTakeover: true, Oldest: []conntrackd.Tuple{idle}}
		f.conntrack.CopiedReturns(map[conntrackd.Tuple]bool{idle: held}, nil)
		return f
	}
	{
		// conntrackd keeps adding copies of the peer's new connections, and the
		// copy holds the peer's oldest connection
		f := standby(t, true)
		report := f.rounds(t, 2)
		assert.True(t, report.Ready)
		assert.True(t, report.PeerReady)
		assert.True(t, report.PeerCanTakeover)
		// A pass over the copies reads them all, so the peer's oldest
		// connection is checked once, not every round.
		f.rounds(t, 10)
		require.Equal(t, 1, f.conntrack.CopiedCallCount())
		_, wanted := f.conntrack.CopiedArgsForCall(0)
		assert.Equal(t, []conntrackd.Tuple{idle}, wanted)
		// It's checked again after 5 minutes.
		f.rounds(t, 50)
		assert.Equal(t, 2, f.conntrack.CopiedCallCount())
		assert.True(t, f.rounds(t, 1).Ready)
	}
	{
		// When copies stop arriving, as when the peer's conntrackd stops, the
		// NAT stays ready for copyWindow and then replicationRounds more
		f := standby(t, true)
		require.True(t, f.rounds(t, 2).Ready)
		f.arriving = false
		assert.True(t, f.rounds(t, 6).Ready)
		assert.False(t, f.rounds(t, 1).Ready)
	}
	{
		// A count that moved since a read long ago doesn't show copies
		// arriving now. After stats fail for a minute, the NAT is ready again
		// only once the count moves between two reads.
		f := standby(t, true)
		require.True(t, f.rounds(t, 2).Ready)
		f.statsErr = errors.New("timed out")
		require.False(t, f.rounds(t, 12).Ready)
		f.statsErr = nil
		assert.False(t, f.rounds(t, 1).Ready)
		assert.True(t, f.rounds(t, 1).Ready)
	}
	{
		// A copy missing the peer's oldest connection, for example after this
		// NAT's conntrackd restarted and churn alone refilled it, isn't ready,
		// and is checked again every 15 s. After 70 s, longer than the peer
		// takes to stop reporting a connection that closed, the NAT asks for a
		// full copy, then waits 30 s before asking again.
		f := standby(t, false)
		assert.False(t, f.rounds(t, 3).Ready)
		assert.Equal(t, 1, f.conntrack.CopiedCallCount())
		assert.False(t, f.rounds(t, 1).Ready)
		assert.Equal(t, 2, f.conntrack.CopiedCallCount())
		f.rounds(t, 10)
		assert.Zero(t, f.conntrack.RequestResyncCallCount())
		f.rounds(t, 1)
		assert.Equal(t, 1, f.conntrack.RequestResyncCallCount())
		f.rounds(t, 5)
		assert.Equal(t, 1, f.conntrack.RequestResyncCallCount())
		f.rounds(t, 1)
		assert.Equal(t, 2, f.conntrack.RequestResyncCallCount())
		// Once the copy holds it, the next check finds it
		f.conntrack.CopiedReturns(map[conntrackd.Tuple]bool{idle: true}, nil)
		f.rounds(t, 2)
		assert.True(t, f.rounds(t, 1).Ready)
	}
	{
		// An owner doesn't ask, because its copy would hold the former owner's old entries
		f := standby(t, false)
		f.serving = true
		f.rounds(t, 120)
		assert.Zero(t, f.conntrack.RequestResyncCallCount())
	}
	{
		// A NAT whose conntrackd restarted, which starts its count of copies
		// added over, isn't ready until it checks the new copy, even if the
		// copy refilled before the round
		f := standby(t, true)
		require.True(t, f.rounds(t, 2).Ready)
		f.added = 0
		f.conntrack.CopiedReturns(map[conntrackd.Tuple]bool{}, nil)
		assert.False(t, f.rounds(t, 1).Ready)
		f.rounds(t, 3)
		assert.Equal(t, 2, f.conntrack.CopiedCallCount())
	}
	{
		// A NAT that steps down isn't ready until it checks the new owner's full copy
		f := standby(t, true)
		f.serving = true
		require.True(t, f.rounds(t, 2).Ready)
		f.serving = false
		f.conntrack.CopiedReturns(map[conntrackd.Tuple]bool{}, nil)
		assert.False(t, f.rounds(t, 1).Ready)
	}
	{
		// Nor is a standby whose takeover failed after conntrackd flushed its
		// caches. It never served, and the flush doesn't lower conntrackd's
		// count of copies added, but its copy refilled without the peer's
		// idle connection.
		f := standby(t, true)
		require.True(t, f.rounds(t, 2).Ready)
		f.conntrack.FlushesReturns(1)
		f.conntrack.CopiedReturns(map[conntrackd.Tuple]bool{}, nil)
		assert.False(t, f.rounds(t, 1).Ready)
		assert.False(t, f.rounds(t, 20).Ready)
	}
	{
		// A board read that fails for a round keeps what passes found, so the
		// NAT is ready again without another pass over its copies
		f := standby(t, true)
		require.True(t, f.rounds(t, 2).Ready)
		fresh := f.peer
		f.peer = nil
		f.rounds(t, 1)
		f.peer = fresh
		assert.True(t, f.rounds(t, 1).Ready)
		assert.Equal(t, 1, f.conntrack.CopiedCallCount())
	}
	{
		// When passes over the copies keep failing, what they found stops
		// counting 10 minutes after the pass that found it, and the NAT stops
		// being ready replicationRounds later
		f := standby(t, true)
		require.True(t, f.rounds(t, 2).Ready)
		f.conntrack.CopiedReturns(nil, errors.New("conntrackd -e failed"))
		assert.True(t, f.rounds(t, 121).Ready)
		assert.False(t, f.rounds(t, 1).Ready)
	}
	{
		// A stale peer report is not trusted
		f := standby(t, true)
		f.peer.Stale = true
		report := f.rounds(t, 2)
		assert.False(t, report.Ready)
		assert.False(t, report.PeerReady)
		assert.False(t, report.PeerCanTakeover)
	}
}

func TestRoundCopiedShare(t *testing.T) {
	// standby returns a standby whose copy holds copied of the peer's 100,000
	// connections.
	standby := func(t *testing.T, copied int) *fixture {
		f := newFixture(t)
		f.peer = &health.Report{TrackedConnections: 100000}
		f.tracked, f.copied = 3, copied
		return f
	}
	{
		// A copy of 70%, as after a full copy lost part of its burst, is not
		// ready, though it holds the sampled connections. Once it has stayed
		// short for 30 s, longer than a large copy takes to arrive, the
		// standby asks for a full copy.
		f := standby(t, 70000)
		assert.False(t, f.rounds(t, 6).Ready)
		assert.Zero(t, f.conntrack.RequestResyncCallCount())
		assert.False(t, f.rounds(t, 1).Ready)
		assert.Equal(t, 1, f.conntrack.RequestResyncCallCount())
	}
	{
		f := standby(t, 96000)
		assert.True(t, f.rounds(t, 2).Ready)
		assert.Zero(t, f.conntrack.RequestResyncCallCount())
	}
	{
		// Exactly 95% is enough, one connection fewer is not
		assert.True(t, standby(t, 95000).rounds(t, 2).Ready)
		assert.False(t, standby(t, 94999).rounds(t, 2).Ready)
	}
	{
		// In a small table, a copy lacking the few connections opened since the
		// owner's report is still ready, up to 100 of them
		f := standby(t, 8)
		f.peer.TrackedConnections = 9
		assert.True(t, f.rounds(t, 2).Ready)
		f = standby(t, 400)
		f.peer.TrackedConnections = 500
		assert.True(t, f.rounds(t, 2).Ready)
		f = standby(t, 399)
		f.peer.TrackedConnections = 500
		assert.False(t, f.rounds(t, 2).Ready)
	}
	{
		// One short round, as when the owner counted a burst of new
		// connections before their copies arrived, doesn't stop a ready
		// standby being ready
		f := standby(t, 96000)
		require.True(t, f.rounds(t, 2).Ready)
		f.copied = 58000
		assert.True(t, f.rounds(t, 1).Ready)
		f.copied = 96000
		assert.True(t, f.rounds(t, 1).Ready)
		// Nor does another single short round later, since the good round
		// in between ended the first one
		f.copied = 58000
		assert.True(t, f.rounds(t, 1).Ready)
	}
	{
		// A copy that stays short, as when a full copy lost part of its
		// burst, stops being ready in its second short round, not
		// replicationRounds later
		f := standby(t, 96000)
		require.True(t, f.rounds(t, 2).Ready)
		f.copied = 58000
		assert.True(t, f.rounds(t, 1).Ready)
		assert.False(t, f.rounds(t, 1).Ready)
	}
	{
		// Rounds whose counts can't be read neither end nor extend a run of
		// short rounds
		f := standby(t, 96000)
		require.True(t, f.rounds(t, 2).Ready)
		f.copied = 58000
		assert.True(t, f.rounds(t, 1).Ready)
		f.statsErr = errors.New("timed out")
		f.rounds(t, 1)
		f.statsErr = nil
		assert.False(t, f.rounds(t, 1).Ready)
	}
	{
		// A standby whose conntrackd restarted empty stops being ready in the
		// first short round, because the restart started its count of copies
		// added over
		f := standby(t, 96000)
		require.True(t, f.rounds(t, 2).Ready)
		f.copied, f.added = 40, 0
		assert.False(t, f.rounds(t, 1).Ready)
	}
	{
		// While a copy is short, passes over it still count, so it isn't read
		// again every 15 s, and the standby is ready in the round its copy
		// reaches 95%.
		idle := conntrackd.Tuple{Src: netip.MustParseAddr("172.31.94.10"), Dst: netip.MustParseAddr("192.0.2.3"), SrcPort: 40002, DstPort: 5432}
		f := standby(t, 70000)
		f.peer.Oldest = []conntrackd.Tuple{idle}
		f.conntrack.CopiedReturns(map[conntrackd.Tuple]bool{idle: true}, nil)
		assert.False(t, f.rounds(t, 12).Ready)
		assert.Equal(t, 1, f.conntrack.CopiedCallCount())
		f.copied = 96000
		assert.True(t, f.rounds(t, 1).Ready)
	}
	{
		// Without its own counts, a standby can't show its copy is complete
		f := standby(t, 96000)
		f.conntrack.StatsReturns("cache internal:\ncurrent active connections: 3\n", nil)
		assert.False(t, f.rounds(t, 2).Ready)
		// Nor does it ask for a full copy over stats it couldn't read
		f.rounds(t, 20)
		assert.Zero(t, f.conntrack.RequestResyncCallCount())
	}
	{
		// Nor without the owner's count. An owner whose conntrackd didn't
		// answer reports 0 connections, which any copy would cover.
		f := standby(t, 40)
		f.peer.TrackedConnections, f.peer.TrackedUnknown = 0, true
		assert.False(t, f.rounds(t, 2).Ready)
		f.rounds(t, 20)
		assert.Zero(t, f.conntrack.RequestResyncCallCount())
	}
	{
		// One round whose counts can't be read, such as a slow conntrackd -s
		// while a large copy arrives, doesn't undo a good copy. The standby
		// stays ready for replicationRounds, as after any failed check.
		f := standby(t, 96000)
		require.True(t, f.rounds(t, 2).Ready)
		f.statsErr = errors.New("timed out")
		report := f.rounds(t, 1)
		assert.True(t, report.Ready)
		// Its report says its own count is unknown, not 0
		assert.True(t, report.TrackedUnknown)
		f.statsErr = nil
		assert.False(t, f.rounds(t, 1).TrackedUnknown)
	}
	{
		// Rounds whose counts can't be read don't restart the 30 s a short
		// copy waits before asking for a full copy again.
		f := standby(t, 70000)
		for range 4 {
			f.rounds(t, 1)
			f.statsErr = errors.New("timed out")
			f.rounds(t, 1)
			f.statsErr = nil
		}
		assert.Equal(t, 1, f.conntrack.RequestResyncCallCount())
	}
	{
		// An owner's copy is of the standby's table, which still counts the
		// owner's old table for 60 s after a handover, so the share doesn't
		// apply.
		f := standby(t, 3)
		f.serving = true
		assert.True(t, f.rounds(t, 2).Ready)
	}
}

func TestRoundOldest(t *testing.T) {
	oldest := []conntrackd.Tuple{{Src: netip.MustParseAddr("10.0.16.5"), Dst: netip.MustParseAddr("192.0.2.9"), SrcPort: 1000, DstPort: 443}}
	{
		// A NAT publishes its oldest connections once a pass reads them, and
		// reads them again only every minute, because a pass has conntrackd
		// write its whole cache
		f := newFixture(t)
		f.serving = true
		f.conntrack.OldestReturns(oldest, nil)
		f.rounds(t, 1)
		assert.Equal(t, oldest, f.rounds(t, 1).Oldest)
		f.rounds(t, 58)
		assert.Equal(t, 1, f.conntrack.OldestCallCount())
		f.rounds(t, 1)
		assert.Equal(t, 2, f.conntrack.OldestCallCount())
	}
	{
		// A NAT that starts or stops serving reads its oldest connections again
		// at once: the ones it read in the other role belong to another table
		f := newFixture(t)
		f.conntrack.OldestReturns(oldest, nil)
		f.rounds(t, 2)
		require.Equal(t, 1, f.conntrack.OldestCallCount())
		f.serving = true
		f.rounds(t, 1)
		assert.Equal(t, 2, f.conntrack.OldestCallCount())
	}
	{
		// A failed pass publishes no list. What it read may cover only part
		// of the table, and the previous list may hold a connection that
		// closed since, which the peer would miss for longer than it waits.
		f := newFixture(t)
		f.serving = true
		f.conntrack.OldestReturns(oldest, nil)
		f.rounds(t, 2)
		f.conntrack.OldestReturns(nil, errors.New("conntrackd -i timed out"))
		assert.Empty(t, f.rounds(t, 60).Oldest)
		assert.Equal(t, 2, f.conntrack.OldestCallCount())
		// The next pass that reads them publishes them again
		f.conntrack.OldestReturns(oldest, nil)
		assert.Equal(t, oldest, f.rounds(t, 61).Oldest)
	}
	{
		// A round doesn't wait for a pass, however long conntrackd takes to
		// write its cache, and only one pass runs at a time
		f := newFixture(t)
		f.serving = true
		started, release := make(chan struct{}, 2), make(chan struct{})
		f.conntrack.OldestCalls(func(context.Context, int) ([]conntrackd.Tuple, error) {
			started <- struct{}{}
			<-release
			return oldest, nil
		})
		for range 120 {
			f.monitor.Round(t.Context())
			f.clock.now += health.ServingInterval
		}
		<-started
		assert.Empty(t, started, "a second pass started while the first ran")
		close(release)
		health.WaitForScans(f.monitor)
		assert.Equal(t, oldest, f.rounds(t, 1).Oldest)
	}
}

func TestRoundServing(t *testing.T) {
	{
		// The shared identity is probed only while serving
		f := newFixture(t)
		report := f.rounds(t, 1)
		assert.True(t, report.PathHealthy)
		_, target := f.prober.UploadArgsForCall(0)
		assert.Equal(t, "nat-own", target.Namespace)
		assert.Equal(t, 1, f.reports.ReadCallCount())
		// Every round's report is posted for the peer
		require.Equal(t, 1, f.reports.PublishCallCount())
		_, posted, interval := f.reports.PublishArgsForCall(0)
		assert.Equal(t, report, posted)
		assert.Equal(t, health.StandbyInterval, interval)
	}
	{
		// A failed upload through the shared Elastic IP fails the path
		f := newFixture(t)
		f.serving = true
		f.prober.UploadReturnsOnCall(0, probe.Flow{}, errors.New("timeout"))
		assert.False(t, f.rounds(t, 1).PathHealthy)
	}
	{
		// While serving, only the shared identity is probed, and its connection is advertised
		f := newFixture(t)
		f.serving = true
		flow := probe.Flow{Src: netip.MustParseAddr("172.31.94.6"), SrcPort: 40000, DstPort: 443}
		f.prober.UploadReturns(flow, nil)
		report := f.rounds(t, 1)
		require.Equal(t, 1, f.prober.UploadCallCount())
		_, target := f.prober.UploadArgsForCall(0)
		assert.Equal(t, "nat-shared", target.Namespace)
		assert.Equal(t, []probe.Flow{flow}, report.Flows)
	}
}

func TestLatest(t *testing.T) {
	f := newFixture(t)
	assert.True(t, f.monitor.Latest().Stale, "no round has run yet")
	f.rounds(t, 2)
	report := f.monitor.Latest()
	assert.False(t, report.Stale)
	assert.True(t, report.CanTakeover)

	// A monitor that stops completing rounds reports nothing usable.
	f.clock.now += health.StaleAfter(health.StandbyInterval)
	report = f.monitor.Latest()
	assert.True(t, report.Stale)
	assert.False(t, report.CanForward)
	assert.False(t, report.CanTakeover)
	assert.False(t, report.PathHealthy)
}

func TestRoundPeerFailure(t *testing.T) {
	{
		// A standby that proves its path while the owner is failing confirms the
		// owner's failure
		f := newFixture(t)
		f.peer = &health.Report{ConsecutiveFailures: 1}
		report := f.rounds(t, 1)
		assert.True(t, report.ProvenWhilePeerFailing)
	}
	{
		// A standby that cannot prove its path either, as in a receiver outage,
		// does not
		f := newFixture(t)
		f.peer = &health.Report{ConsecutiveFailures: 1}
		f.prober.UploadReturns(probe.Flow{}, errors.New("timeout"))
		assert.False(t, f.rounds(t, 1).ProvenWhilePeerFailing)
	}
	{
		// Without a failing peer there is nothing to confirm
		f := newFixture(t)
		f.peer = &health.Report{}
		assert.False(t, f.rounds(t, 1).ProvenWhilePeerFailing)
	}
	{
		// An owner learns from the standby's report that its failure is its own
		f := newFixture(t)
		f.serving = true
		f.peer = &health.Report{ProvenWhilePeerFailing: true}
		assert.True(t, f.rounds(t, 1).PeerConfirmedFailure)
		f.peer = &health.Report{ProvenWhilePeerFailing: true, Stale: true}
		assert.False(t, f.rounds(t, 1).PeerConfirmedFailure, "a stale peer report confirms nothing")
	}
}

func TestRoundReportsSharedPorts(t *testing.T) {
	f := newFixture(t)
	f.serving = true
	f.portsUsed = 0.71
	assert.InDelta(t, 0.71, f.rounds(t, 1).SharedPortsUsed, 1e-9)
}

func TestRoundReportsReleases(t *testing.T) {
	{
		f := newFixture(t)
		f.serving = true
		f.peer = &health.Report{Release: "v0.1.0", Serving: false}
		report := f.rounds(t, 1)
		assert.Equal(t, "v0.2.0", report.Release)
		assert.True(t, report.Serving)
		assert.Equal(t, "v0.1.0", report.PeerRelease)
		assert.False(t, report.PeerServing)
	}
	{
		f := newFixture(t)
		f.peer = &health.Report{Release: "v0.1.0", Serving: true}
		report := f.rounds(t, 1)
		assert.False(t, report.Serving)
		assert.True(t, report.PeerServing)
	}
	{
		// Without a fresh peer report, nothing about the peer is known.
		f := newFixture(t)
		f.peer = &health.Report{Release: "v0.1.0", Serving: true, Stale: true}
		report := f.rounds(t, 1)
		assert.Empty(t, report.PeerRelease)
		assert.False(t, report.PeerServing)
	}
}

func TestRoundLogging(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	// loggedRounds returns how many health rounds were logged since the last call.
	loggedRounds := func() int {
		count := strings.Count(logs.String(), `"msg":"health round"`)
		logs.Reset()
		return count
	}

	f := newFixture(t)
	f.serving = true
	{
		// While nothing changes, the owner logs one round a minute, not one a second
		f.rounds(t, 1)
		assert.Contains(t, logs.String(), `"release":"v0.2.0"`)
		assert.Equal(t, 1, loggedRounds())
		f.rounds(t, 59)
		assert.Equal(t, 0, loggedRounds())
		f.rounds(t, 1)
		assert.Equal(t, 1, loggedRounds())
	}
	{
		// A change is logged at once
		f.peer = &health.Report{Ready: true}
		assert.True(t, f.rounds(t, 1).PeerReady)
		assert.Equal(t, 1, loggedRounds())
		f.rounds(t, 1)
		assert.Equal(t, 0, loggedRounds())
	}
	{
		// A table at its limit that drops in some rounds and not others
		// doesn't log every healthy round
		full := false
		f.table.ReadConnectionTableCalls(func(context.Context) (network.ConnectionTable, error) {
			full = !full
			drops := uint64(0)
			if full {
				drops = 40
			}
			return network.ConnectionTable{Connections: 262133, Max: 262144, Drops: drops}, nil
		})
		f.rounds(t, 10)
		assert.Equal(t, 0, loggedRounds())
	}
	{
		// Every failed round is logged, with its probe error
		f.prober.UploadReturns(probe.Flow{}, errors.New("upload timed out"))
		f.table.ReadConnectionTableReturns(network.ConnectionTable{Connections: 1200, Max: 262144}, nil)
		f.rounds(t, 3)
		assert.Equal(t, 3, strings.Count(logs.String(), `"probe_error":"upload timed out"`))
		assert.Equal(t, 3, loggedRounds())
	}
}

func TestConnectionTableWarnings(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	// logged returns how many times msg was logged since the last call.
	logged := func(msg string) int {
		count := strings.Count(logs.String(), `"msg":"`+msg)
		logs.Reset()
		return count
	}

	f := newFixture(t)
	f.serving = true
	{
		// A nearly full table is warned about once a minute
		f.tableReadings(236000, 262144, 0)
		f.rounds(t, 60)
		assert.Equal(t, 1, logged("the connection table is nearly full"))
		f.rounds(t, 1)
		assert.Equal(t, 1, logged("the connection table is nearly full"))
	}
	{
		// So is a full one, and a probe that failed because of it
		f.tableReadings(262133, 262144, 40)
		f.prober.UploadReturns(probe.Flow{}, errors.New("i/o timeout"))
		f.rounds(t, 60)
		output := logs.String()
		assert.Equal(t, 1, strings.Count(output, `"msg":"the connection table is full, so the kernel drops new connections.`))
		assert.Equal(t, 1, strings.Count(output, `"msg":"the health probe failed because this NAT's connection table is full, so it doesn't count as a path failure"`))
		assert.Contains(t, output, `"connections":262133,"max_connections":262144,"dropped":40`)
		// The health round too, like a healthy one's, because a full table
		// can last hours
		assert.Equal(t, 1, strings.Count(output, `"msg":"health round"`))
		assert.Equal(t, 1, strings.Count(output, `"table_full":true`))
		assert.Zero(t, logged("the connection table is nearly full"))
	}
}

func TestCongestedPathWarning(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	f := newFixture(t)
	f.serving = true
	f.prober.UploadReturns(probe.Flow{}, errTimeout)
	f.prober.HandshakesReturns(7, nil)
	f.rounds(t, 61)
	output := logs.String()
	// Once a minute, and so is the health round, like a healthy one's: an
	// overload can last hours
	assert.Equal(t, 2, strings.Count(output, `"msg":"the health probe failed, but the path is alive, so forwarding is congested and it doesn't count as a path failure"`))
	// The repeat says how many rounds in the window were congested or failed
	assert.Contains(t, output, `"handshakes":7,"attempts":40,"window_bad_rounds":61,"window_rounds":61}`)
	assert.Equal(t, 2, strings.Count(output, `"msg":"health round"`))
	assert.Equal(t, 2, strings.Count(output, `"congested":true`))
	assert.Equal(t, 2, strings.Count(output, `"handshakes":7}`))
	// The end of the congestion is logged at once
	logs.Reset()
	f.prober.UploadReturns(probe.Flow{}, nil)
	f.rounds(t, 1)
	assert.Equal(t, 1, strings.Count(logs.String(), `"msg":"health round"`))
}
