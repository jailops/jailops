package reconcile_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/reconcile"
)

func bootReading(sec int64) string {
	return fmt.Sprintf("{ sec = %d, usec = 1 } boot", sec)
}

func bootRec(t *testing.T, record string, recorded time.Time, now time.Time, bootSec int64) *reconcile.Reconciler {
	t.Helper()
	f := filepath.Join(t.TempDir(), "boot-id")
	if record != "" {
		if err := os.WriteFile(f, []byte(record+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f, recorded, recorded); err != nil {
			t.Fatal(err)
		}
	}
	return reconcile.New(reconcile.Config{BootStateFile: f}, reconcile.Env{
		Sysctl: func(context.Context, string) (string, error) { return bootReading(bootSec), nil },
		Clock:  &fakeClock{now: now}})
}

// A host that reboots twice within ten minutes is a new boot for the jails that start with the host (the readings of
// kern.boottime are inside the tolerance for a clock that was set).
func TestHostThatRebootedTwiceInTenMinutesBootsItsJails(t *testing.T) {
	now := time.Date(2026, 11, 23, 19, 56, 35, 0, time.UTC)
	first := now.Add(-9 * time.Minute) // the first boot and the record of it
	r := bootRec(t, bootReading(first.Unix()), first.Add(20*time.Second), now, now.Add(-8*time.Second).Unix())
	if !r.HostBootedForTest(context.Background()) {
		t.Fatal("a second boot nine minutes after the first was taken for the same boot: no jail would start")
	}
}

// A clock that is set during a boot moves kern.boottime; that is not a boot.
func TestClockStepIsNotABoot(t *testing.T) {
	now := time.Date(2026, 11, 23, 19, 56, 35, 0, time.UTC)
	boot := now.Add(-2 * time.Hour)
	// recorded an hour ago, the clock was set five minutes forward since: the reading moved, the host stayed up
	r := bootRec(t, bootReading(boot.Unix()), now.Add(-time.Hour), now, boot.Add(5*time.Minute).Unix())
	if r.HostBootedForTest(context.Background()) {
		t.Fatal("a clock step was taken for a boot: the daemon would start jails the administrator stopped")
	}
}

func TestSameBootReadingIsNotABoot(t *testing.T) {
	now := time.Date(2026, 11, 23, 19, 56, 35, 0, time.UTC)
	boot := now.Add(-3 * time.Hour)
	r := bootRec(t, bootReading(boot.Unix()), boot.Add(30*time.Second), now, boot.Unix())
	if r.HostBootedForTest(context.Background()) {
		t.Fatal("a daemon that started again on a host that stayed up booted its jails")
	}
}

func TestFirstStartBoots(t *testing.T) {
	now := time.Date(2026, 11, 23, 19, 56, 35, 0, time.UTC)
	r := bootRec(t, "", now, now, now.Add(-time.Minute).Unix())
	if !r.HostBootedForTest(context.Background()) {
		t.Fatal("the first start of the daemon did not boot its jails")
	}
}

// bootIDRec is bootRec on a host that has kern.boot_id: a new random value on every boot.
func bootIDRec(t *testing.T, record string, recorded, now time.Time, bootSec int64, bootID string) (*reconcile.Reconciler, string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "boot-id")
	if record != "" {
		if err := os.WriteFile(f, []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f, recorded, recorded); err != nil {
			t.Fatal(err)
		}
	}
	return reconcile.New(reconcile.Config{BootStateFile: f}, reconcile.Env{
		Sysctl: func(context.Context, string) (string, error) { return bootReading(bootSec), nil },
		BootID: func(context.Context) (string, error) { return bootID, nil },
		Clock:  &fakeClock{now: now}}), f
}

// A host that boots again within a minute of its previous boot (a reboot at 41 seconds of uptime, a power cut 59
// seconds after the boot) is a new boot: kern.boottime moved by less than the tolerance for a clock that was set, and
// the daemon wrote its record less than a minute before the reboot, so only the boot identity tells the two apart.
func TestQuickRebootIsABoot(t *testing.T) {
	first := time.Date(2026, 12, 30, 7, 51, 28, 0, time.UTC)
	for _, c := range []struct {
		name   string
		uptime time.Duration // of the first boot when it went down
	}{{"shutdown -r at 41 s", 41 * time.Second}, {"power cut at 59 s", 59 * time.Second}} {
		t.Run(c.name, func(t *testing.T) {
			boot2 := first.Add(c.uptime + 5*time.Second)
			now := boot2.Add(29 * time.Second)
			record := bootReading(first.Unix()) + "\nboot_id 0a0a0a0a\n"
			r, _ := bootIDRec(t, record, first.Add(20*time.Second), now, boot2.Unix(), "0b0b0b0b")
			if !r.HostBootedForTest(context.Background()) {
				t.Fatal("a reboot within a minute of the previous boot was taken for a restart of the daemon: the jails with boot.autostart stay down")
			}
		})
	}
}

// The boot identity decides when the host has one: a clock set by hours during the boot moves kern.boottime by
// hours, and it is still the same boot.
func TestSameBootIDIsNotABoot(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	boot := now.Add(-2 * time.Hour)
	record := bootReading(boot.Unix()) + "\nboot_id 0a0a0a0a\n"
	r, _ := bootIDRec(t, record, now.Add(-time.Hour), now, boot.Add(-3*time.Hour).Unix(), "0a0a0a0a")
	if r.HostBootedForTest(context.Background()) {
		t.Fatal("a daemon restart on the same boot (the clock set by three hours) started the jails")
	}
}

// The record of an earlier release holds kern.boottime alone: the first start after the upgrade (a daemon restart on a
// host that stayed up) judges by it, starts no jail, and records the boot identity for the next start.
func TestRecordWithoutBootIDIsJudgedByBoottime(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	boot := now.Add(-3 * time.Hour)
	r, f := bootIDRec(t, bootReading(boot.Unix())+"\n", boot.Add(30*time.Second), now, boot.Unix(), "0a0a0a0a")
	if r.HostBootedForTest(context.Background()) {
		t.Fatal("the first restart after an upgrade of the daemon started the jails")
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if want := "boot_id 0a0a0a0a"; !strings.Contains(string(b), want) {
		t.Fatalf("the record does not hold the boot identity afterwards: %q", b)
	}
}

// A record written while kern.boottime could not be read holds the boot identity alone; it still tells a restart.
func TestRecordWithBootIDAloneIsRead(t *testing.T) {
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	f := filepath.Join(t.TempDir(), "boot-id")
	if err := os.WriteFile(f, []byte("\nboot_id 0a0a0a0a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := reconcile.New(reconcile.Config{BootStateFile: f}, reconcile.Env{
		Sysctl: func(context.Context, string) (string, error) { return "", nil },
		BootID: func(context.Context) (string, error) { return "0a0a0a0a", nil },
		Clock:  &fakeClock{now: now}})
	if r.HostBootedForTest(context.Background()) {
		t.Fatal("a restart on the same boot was taken for a boot: the record without a boot time lost its boot identity")
	}
}
