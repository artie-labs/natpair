package config

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/artie-labs/natpair/internal/instance"
	"github.com/artie-labs/natpair/internal/probe"
)

func TestLoadNAT(t *testing.T) {
	cfg, err := LoadNAT("testdata/nat.json")
	require.NoError(t, err)
	assert.Equal(t, "example/v3/ownership", cfg.LeaseRecordID("ownership"))

	// OwnProbe expects the public IP read from the instance metadata service.
	cfg.Instance = instance.Facts{PublicIP: netip.MustParseAddr("192.0.2.10")}
	assert.Equal(t, probe.Target{URL: "https://probe.example.invalid/nat", ExpectedIP: netip.MustParseAddr("192.0.2.10"), Namespace: "natpair-own", Source: netip.MustParseAddr("198.18.0.2")}, cfg.OwnProbe())
	assert.Equal(t, probe.Target{URL: "https://probe.example.invalid/nat", ExpectedIP: netip.MustParseAddr("192.0.2.100"), Namespace: "natpair-shared", Source: netip.MustParseAddr("198.18.0.6")}, cfg.SharedProbe())
	assert.Equal(t, netip.MustParseAddr("198.18.0.5"), cfg.SharedCanary().Host())
}

func TestLoadNATRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nat.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"pair":"example","probe_commands":[]}`), 0o600))
	_, err := LoadNAT(path)
	assert.ErrorContains(t, err, `unknown field "probe_commands"`)
}

func TestValidate(t *testing.T) {
	valid, err := LoadNAT("testdata/nat.json")
	require.NoError(t, err)
	edit := func(change func(*NAT)) error {
		contents, err := json.Marshal(valid)
		require.NoError(t, err)
		var cfg NAT
		require.NoError(t, json.Unmarshal(contents, &cfg))
		change(&cfg)
		return cfg.Validate()
	}
	assert.ErrorContains(t, edit(func(c *NAT) { c.Pair = "" }), "pair is required")
	assert.ErrorContains(t, edit(func(c *NAT) { c.SharedAddress = netip.MustParsePrefix("10.0.1.100/32") }), "shared_address must be an IPv4 address with its subnet prefix length")
	assert.ErrorContains(t, edit(func(c *NAT) { c.ProtectedCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.16.1/20")} }), "must be an IPv4 network address")
	assert.ErrorContains(t, edit(func(c *NAT) { c.ProbeURL = "" }), "must be an HTTPS URL")
	assert.ErrorContains(t, edit(func(c *NAT) { c.ProbeURL = "http://probe.example.invalid/nat" }), "must be an HTTPS URL")
	assert.ErrorContains(t, edit(func(c *NAT) { c.SharedPublicIP = netip.Addr{} }), "shared_public_ip must be an IPv4 address")
	assert.ErrorContains(t, edit(func(c *NAT) { c.PeerIP = netip.Addr{} }), "peer_ip must be an IPv4 address")
	assert.ErrorContains(t, edit(func(c *NAT) { c.ProtectedCIDRs = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")} }), "overlaps the canary subnets")
	assert.EqualError(t, edit(func(c *NAT) { c.MaxConnections = 300000 }), "max_connections must be one of [65536 131072 262144 524288 1048576 2097152 4194304]")
	assert.NoError(t, edit(func(c *NAT) { c.MaxConnections = 524288 }))
	assert.EqualError(t, edit(func(c *NAT) { c.ReleaseURL = "http://example.com/releases" }), "release_url must start with https:// or s3://")
	assert.NoError(t, edit(func(c *NAT) { c.ReleaseURL = "s3://example-mirror/natpair" }))
	assert.EqualError(t, edit(func(c *NAT) { c.Shaping = &Shaping{RateMbps: -1} }), "shaping.rate_mbps must be 0, to compute it from the instance type, or more")
	assert.EqualError(t, edit(func(c *NAT) { c.Shaping = &Shaping{Enabled: new(false), RateMbps: 4000} }), "shaping.rate_mbps can't be set when shaping is disabled")
	assert.NoError(t, edit(func(c *NAT) { c.Shaping = &Shaping{} }))
	assert.NoError(t, edit(func(c *NAT) { c.Shaping = &Shaping{Enabled: new(false)} }))
	assert.NoError(t, edit(func(c *NAT) { c.Shaping = &Shaping{Enabled: new(true), RateMbps: 4000} }))
}

func TestLoadNATShaping(t *testing.T) {
	load := func(shaping string) *Shaping {
		contents, err := os.ReadFile("testdata/nat.json")
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "nat.json")
		require.NoError(t, os.WriteFile(path, []byte(strings.Replace(string(contents), "{", "{"+shaping, 1)), 0o600))
		cfg, err := LoadNAT(path)
		require.NoError(t, err)
		return cfg.Shaping
	}
	assert.Nil(t, load(""))
	assert.Equal(t, &Shaping{}, load(`"shaping": {},`))
	assert.Equal(t, &Shaping{RateMbps: 4000}, load(`"shaping": {"rate_mbps": 4000},`))
	assert.Equal(t, &Shaping{Enabled: new(false)}, load(`"shaping": {"enabled": false},`))
	assert.Equal(t, &Shaping{Enabled: new(true)}, load(`"shaping": {"enabled": true},`))
}

func TestUploadRate(t *testing.T) {
	// rate returns the computed rate for an instance type's baseline
	// bandwidth in Mbit/s and vCPUs, with shaping omitted (the default).
	rate := func(baselineMbps, vcpus int) int {
		return NAT{Instance: instance.Facts{Bandwidth: instance.Bandwidth{BaselineMbps: baselineMbps, VCPUs: vcpus}}}.UploadRate()
	}
	{
		// c7gn.medium: 90% of its 3.125 Gbit/s baseline, under the gateway cap
		assert.Equal(t, 2812, rate(3125, 1))
		// c7gn.large and c7gn.xlarge: 95% of the 5 Gbit/s gateway cap
		assert.Equal(t, 4750, rate(6250, 2))
		assert.Equal(t, 4750, rate(12500, 4))
		// c6gn.medium, whose baseline is 1.6 Gbit/s
		assert.Equal(t, 1440, rate(1600, 1))
	}
	{
		// From 32 vCPUs, the gateway cap is half the baseline: c7gn.8xlarge
		// has 100 Gbit/s. One vCPU fewer keeps the 5 Gbit/s cap.
		assert.Equal(t, 47500, rate(100000, 32))
		assert.Equal(t, 4750, rate(100000, 31))
	}
	{
		// The two limits meet at 5,277 Mbit/s of baseline
		assert.Equal(t, 4749, rate(5277, 2))
		assert.Equal(t, 4750, rate(5278, 2))
	}
	{
		// Empty shaping, enabled: true, and shaping.rate_mbps still work
		bw := instance.Facts{Bandwidth: instance.Bandwidth{BaselineMbps: 3125, VCPUs: 1}}
		assert.Equal(t, 2812, NAT{Shaping: &Shaping{}, Instance: bw}.UploadRate())
		assert.Equal(t, 2812, NAT{Shaping: &Shaping{Enabled: new(true)}, Instance: bw}.UploadRate())
		assert.Equal(t, 4000, NAT{Shaping: &Shaping{RateMbps: 4000}, Instance: bw}.UploadRate())
	}
	{
		// Disabled shaping, or missing bandwidth, leaves uploads unshaped
		assert.Equal(t, 0, NAT{Shaping: &Shaping{Enabled: new(false)}, Instance: instance.Facts{Bandwidth: instance.Bandwidth{BaselineMbps: 3125, VCPUs: 1}}}.UploadRate())
		assert.Equal(t, 0, NAT{}.UploadRate())
		assert.Equal(t, 0, NAT{Shaping: &Shaping{}}.UploadRate())
	}
	{
		// ComputesUploadRate gates the EC2 DescribeInstanceTypes lookup
		assert.True(t, NAT{}.ComputesUploadRate())
		assert.True(t, NAT{Shaping: &Shaping{}}.ComputesUploadRate())
		assert.True(t, NAT{Shaping: &Shaping{Enabled: new(true)}}.ComputesUploadRate())
		assert.False(t, NAT{Shaping: &Shaping{RateMbps: 4000}}.ComputesUploadRate())
		assert.False(t, NAT{Shaping: &Shaping{Enabled: new(false)}}.ComputesUploadRate())
	}
}

func TestReleases(t *testing.T) {
	{
		// Unset uses natpair's GitHub releases
		assert.Equal(t, "https://github.com/artie-labs/natpair/releases/download", NAT{}.Releases())
	}
	{
		// A trailing slash is dropped, so URLs join with exactly one
		assert.Equal(t, "s3://example-mirror/natpair", NAT{ReleaseURL: "s3://example-mirror/natpair/"}.Releases())
	}
}

func TestConnectionLimit(t *testing.T) {
	// limit returns the limit for a NAT with memory bytes and no max_connections.
	limit := func(memory uint64) int {
		return NAT{Instance: instance.Facts{MemoryBytes: memory}}.ConnectionLimit()
	}
	{
		// MemTotal on 2, 4 and 8 GiB instances, less what the kernel keeps
		assert.Equal(t, 262144, limit(1903976*1024))
		assert.Equal(t, 524288, limit(3898756*1024))
		assert.Equal(t, 1048576, limit(7906060*1024))
		// and exactly 2, 4 and 8 GiB
		assert.Equal(t, 262144, limit(2<<30))
		assert.Equal(t, 524288, limit(4<<30))
		assert.Equal(t, 1048576, limit(8<<30))
	}
	{
		// A limit is chosen when its peak, 2,600 bytes a connection, fits in
		// half the memory exactly, and not one byte short
		assert.Equal(t, 262144, limit(2*262144*2600))
		assert.Equal(t, 131072, limit(2*262144*2600-1))
	}
	{
		// The limit stays within the values max_connections accepts
		assert.Equal(t, 65536, limit(256<<20))
		assert.Equal(t, 4194304, limit(1<<40))
	}
	{
		// Without a memory reading, the limit is v0.1.1's default, not 0 or
		// the largest
		assert.Equal(t, 262144, NAT{}.ConnectionLimit())
	}
	{
		// An explicit max_connections wins over memory
		assert.Equal(t, 1048576, NAT{MaxConnections: 1048576, Instance: instance.Facts{MemoryBytes: 2 << 30}}.ConnectionLimit())
		assert.Equal(t, 65536, NAT{MaxConnections: 65536, Instance: instance.Facts{MemoryBytes: 8 << 30}}.ConnectionLimit())
	}
}
