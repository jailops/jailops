package top

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"testing"
	"time"
)

// the output of FreeBSD 15.1 as it printed it
const netstatOut = `Name     Mtu Network   Address               Ipkts Ierrs Idrop       Ibytes     Opkts Oerrs       Obytes  Coll
vtnet0  1500 <Link#1>  52:54:00:12:34:56  35846560     0     0  51903308722  18567439     0   1149726801     0
lo0    16384 <Link#2>  lo0                 1891101     0     0   5896706299   1891101     0   5896706299     0
jobd871f7f3f00a  1500 <Link#7>  02:a1:b2:c3:d4:e5      10     0     0         2048        20     0         4096     0
`

const sysctlOut = `vm.loadavg={ 0.76 0.61 0.35 }
kern.cp_time=6476239 12 9810900 122234 131783895
hw.ncpu=2
hw.physmem=4246441984
vm.stats.vm.v_wire_count=379101
vm.stats.vm.v_active_count=26614
vm.stats.vm.v_page_size=4096
kstat.zfs.misc.arcstats.size=36248
`

func TestParseNetstat(t *testing.T) {
	m := ParseNetstat(netstatOut)
	if len(m) != 3 {
		t.Fatalf("%v", m)
	}
	if c := m["vtnet0"]; c.InBytes != 51903308722 || c.OutBytes != 1149726801 {
		t.Fatalf("%+v", c)
	}
	// an interface without a hardware address keeps its columns: the numbers are read from the end
	if c := m["lo0"]; c.InBytes != 5896706299 || c.OutBytes != 5896706299 {
		t.Fatalf("%+v", c)
	}
	if c := m["jobd871f7f3f00a"]; c.InBytes != 2048 || c.OutBytes != 4096 {
		t.Fatalf("%+v", c)
	}
	if got := ParseNetstat("Name Mtu\nvtnet0 1500 <Link#1> x notanumber\n"); len(got) != 0 {
		t.Fatalf("a row that is not numbers is skipped: %v", got)
	}
}

func TestParseSysctl(t *testing.T) {
	at := time.Unix(100, 0)
	h, err := ParseSysctl(sysctlOut, at)
	if err != nil {
		t.Fatal(err)
	}
	if !h.HaveLoad || h.Load != [3]float64{0.76, 0.61, 0.35} || h.NCPU != 2 || h.PhysMem != 4246441984 {
		t.Fatalf("%+v", h)
	}
	if !h.HaveCPU || h.CPUTimes != [5]uint64{6476239, 12, 9810900, 122234, 131783895} {
		t.Fatalf("%+v", h.CPUTimes)
	}
	if !h.HaveMem || h.Wired != 379101 || h.Active != 26614 || h.PageSize != 4096 || !h.HaveARC || h.ARC != 36248 {
		t.Fatalf("%+v", h)
	}
	// a kernel that lacks a name leaves a gap and shifts nothing
	h, err = ParseSysctl("vm.loadavg={ 1.00 2.00 3.00 }\nhw.ncpu=4\n", at)
	if err != nil || !h.HaveLoad || h.NCPU != 4 || h.HaveCPU || h.HaveMem || h.HaveARC {
		t.Fatalf("%+v %v", h, err)
	}
	if _, err := ParseSysctl("sysctl: unknown oid\n", at); err == nil {
		t.Fatal("nothing usable is an error")
	}
	// malformed values are gaps as well
	h, _ = ParseSysctl("vm.loadavg={ x y z }\nkern.cp_time=1 2 3\nhw.ncpu=2\n", at)
	if h.HaveLoad || h.HaveCPU || h.NCPU != 2 {
		t.Fatalf("%+v", h)
	}
}

func TestCPUBusy(t *testing.T) {
	prev := Host{HaveCPU: true, CPUTimes: [5]uint64{100, 0, 100, 0, 800}}
	cur := Host{HaveCPU: true, CPUTimes: [5]uint64{150, 0, 150, 0, 900}}
	if v, ok := CPUBusy(prev, cur); !ok || v != 50 {
		t.Fatalf("%v %v", v, ok)
	}
	if _, ok := CPUBusy(prev, prev); ok {
		t.Fatal("no ticks passed: not known")
	}
	back := Host{HaveCPU: true, CPUTimes: [5]uint64{10, 0, 10, 0, 10}}
	if _, ok := CPUBusy(prev, back); ok {
		t.Fatal("counters that went backwards: not known")
	}
	if _, ok := CPUBusy(Host{}, cur); ok {
		t.Fatal("no previous reading: not known")
	}
}

func TestRate(t *testing.T) {
	if v, ok := Rate(1000, 3000, 2*time.Second); !ok || v != 1000 {
		t.Fatalf("%v %v", v, ok)
	}
	if _, ok := Rate(3000, 1000, time.Second); ok {
		t.Fatal("an interface that was recreated has no rate")
	}
	if _, ok := Rate(1, 2, 0); ok {
		t.Fatal("no time passed")
	}
}

func TestParsePS(t *testing.T) {
	n, cpu, rss := ParsePS(" 0.0  1024\n12.5 20480\n  0.3   512\n\ngarbage\n")
	if n != 3 || cpu != 12.8 || rss != (1024+20480+512)*1024 {
		t.Fatalf("%d %v %d", n, cpu, rss)
	}
	if n, _, _ := ParsePS(""); n != 0 {
		t.Fatal("a jail with no process")
	}
}

// The arguments are those ps(1) of FreeBSD 15.2 answers with the jail's processes alone: -J without -a (which widens it to
// the whole host), and an -o per column (in "-o pcpu=,rss=" the rest is the header of pcpu). Exit status 1 without a
// message is a jail without processes; any other failure stays one.
func TestJailPS(t *testing.T) {
	var got []string
	ps := func(out string, err error) Exec {
		return func(_ context.Context, name string, args ...string) ([]byte, error) {
			got = append([]string{name}, args...)
			return []byte(out), err
		}
	}
	out, err := JailPS(context.Background(), ps("0.0 2384\n", nil), 7, "pcpu", "rss")
	if err != nil || string(out) != "0.0 2384\n" || !slices.Equal(got, []string{"ps", "-J", "7", "-o", "pcpu=", "-o", "rss="}) {
		t.Fatalf("%q %v %q", out, err, got)
	}
	_, exit1 := exec.Command("sh", "-c", "exit 1").Output()
	if out, err := JailPS(context.Background(), ps("", fmt.Errorf("ps: %w", exit1)), 7, "etimes"); err != nil || len(out) != 0 {
		t.Fatalf("a jail without processes: %q %v", out, err)
	}
	_, loud := exec.Command("sh", "-c", "echo 'ps: bad' >&2; exit 1").Output()
	if _, err := JailPS(context.Background(), ps("", fmt.Errorf("ps: %w", loud)), 7, "etimes"); err == nil {
		t.Fatal("a failure with a message is a failure")
	}
	_, exit2 := exec.Command("sh", "-c", "exit 2").Output()
	if _, err := JailPS(context.Background(), ps("", fmt.Errorf("ps: %w", exit2)), 7, "etimes"); err == nil {
		t.Fatal("exit status 2 is a failure")
	}
	if _, err := JailPS(context.Background(), ps("ELAPSED\n", fmt.Errorf("ps: %w", exit1)), 7, "etimes"); err == nil {
		t.Fatal("exit status 1 after ps printed something is a failure")
	}
	// -J 0 is the host's own processes; and ps without a column prints its default ones
	for _, c := range []struct {
		jid  int
		cols []string
	}{{0, []string{"pid"}}, {-1, []string{"pid"}}, {7, nil}} {
		got = nil
		if _, err := JailPS(context.Background(), ps("1\n", nil), c.jid, c.cols...); err == nil || got != nil {
			t.Fatalf("jid %d cols %v: %v, ran %q", c.jid, c.cols, err, got)
		}
	}
}

// ExecDirect hands back what the tool printed together with its failure: sysctl -e prints the names it knows and exits 1.
func TestExecDirectKeepsTheOutputOfAFailure(t *testing.T) {
	defer func(p string) { toolPaths["sysctl"] = p }(toolPaths["sysctl"])
	toolPaths["sysctl"] = "/bin/sh"
	out, err := ExecDirect(context.Background(), "sysctl", "-c", "echo vm.loadavg=1; exit 1")
	if err == nil || string(out) != "vm.loadavg=1\n" {
		t.Fatalf("%q %v", out, err)
	}
}

// The processes of jails are hidden from an unprivileged user when either sysctl is 0.
func TestProcsHidden(t *testing.T) {
	for out, want := range map[string]string{
		"security.bsd.see_other_uids=1\nsecurity.bsd.see_other_gids=1\nsecurity.bsd.see_jail_proc=1\n": "",
		"security.bsd.see_other_uids=0\nsecurity.bsd.see_other_gids=1\nsecurity.bsd.see_jail_proc=1\n": "security.bsd.see_other_uids",
		"security.bsd.see_other_uids=1\nsecurity.bsd.see_other_gids=0\nsecurity.bsd.see_jail_proc=1\n": "security.bsd.see_other_gids",
		"security.bsd.see_other_uids=1\nsecurity.bsd.see_other_gids=1\nsecurity.bsd.see_jail_proc=0\n": "security.bsd.see_jail_proc",
		"security.bsd.see_other_uids=1\n": "", // sysctl -e skips a name the kernel lacks
		"":                                "",
	} {
		x := func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "sysctl" || !slices.Equal(args, []string{"-e", "security.bsd.see_other_uids", "security.bsd.see_other_gids", "security.bsd.see_jail_proc"}) {
				t.Errorf("%s %q", name, args)
			}
			return []byte(out), nil
		}
		if got, err := ProcsHidden(context.Background(), x); got != want || err != nil {
			t.Errorf("%q: %q %v", out, got, err)
		}
	}
	// sysctl failed without a word: nothing is known, which is not "nothing is hidden"
	failed := func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("sysctl: signal: killed")
	}
	if got, err := ProcsHidden(context.Background(), failed); err == nil || got != "" {
		t.Fatalf("a failed sysctl: %q %v", got, err)
	}
	// sysctl -e exits 1 for a name this kernel lacks and still prints the others
	partial := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("security.bsd.see_other_gids=0\n"), errors.New("sysctl: exit status 1")
	}
	if got, err := ProcsHidden(context.Background(), partial); err != nil || got != "security.bsd.see_other_gids" {
		t.Fatalf("a partial reading: %q %v", got, err)
	}
}

func TestExecDirectRefusesATool(t *testing.T) {
	if _, err := ExecDirect(context.Background(), "rm", "-rf", "/"); err == nil {
		t.Fatal("only the tools it reads run")
	}
}
