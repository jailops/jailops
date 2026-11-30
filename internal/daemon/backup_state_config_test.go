package daemon_test

import (
	"strings"
	"testing"

	"jailops.net/jailops/internal/daemon"
)

const backupSection = `pool: tank
backup:
  node: {address: "n:1", fingerprint: "ab", cert_file: /c, key_file: /k}
`

func TestStateScheduleKeys(t *testing.T) {
	for _, c := range []struct {
		name, yaml string
		schedule   string // the state_schedule the service gets
		dir, dump  string
		err        string
	}{
		{"default is daily", backupSection, daemon.DefaultStateSchedule, "", "", ""},
		{"custom", backupSection + "  state_schedule: \"15 4 * * 1\"\n", "15 4 * * 1", "", "", ""},
		{"off", backupSection + "  state_schedule: off\n", "", "", "", ""},
		{"empty is off", backupSection + "  state_schedule: \"\"\n", "", "", "", ""},
		{"a bare key is off", backupSection + "  state_schedule:\n", "", "", "", ""},
		{"a null is off", backupSection + "  state_schedule: ~\n", "", "", "", ""},
		{"invalid", backupSection + "  state_schedule: \"every day\"\n", "", "", "", "backup.state_schedule"},
		{"dump dir and schedule", backupSection + "  state_dump_dir: /var/backups/jailops\n  state_dump_schedule: \"0 * * * *\"\n", daemon.DefaultStateSchedule, "/var/backups/jailops", "0 * * * *", ""},
		{"dump dir alone", backupSection + "  state_dump_dir: /var/backups/jailops\n", daemon.DefaultStateSchedule, "/var/backups/jailops", "", ""},
		{"dump schedule needs a dir", backupSection + "  state_dump_schedule: \"0 * * * *\"\n", "", "", "", "needs backup.state_dump_dir"},
		{"invalid dump schedule", backupSection + "  state_dump_dir: /srv/d\n  state_dump_schedule: nope\n", "", "", "", "backup.state_dump_schedule"},
		{"dump dir in mount_base", backupSection + "  state_dump_dir: /usr/local/jailops/dump\n", "", "", "", "inside mount_base"},
		{"relative dump dir", backupSection + "  state_dump_dir: backups\n", "", "", "", "absolute"},
		{"dump dir in data_dir", backupSection + "  state_dump_dir: /var/db/jailops/dump\n", "", "", "", "inside data_dir"},
		{"dump dir is data_dir", backupSection + "  state_dump_dir: /var/db/jailops\n", "", "", "", "inside data_dir"},
		{"dump dir in a state_dir elsewhere", "state_dir: /srv/state\n" + backupSection + "  state_dump_dir: /srv/state/dump\n", "", "", "", "inside state_dir"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := daemon.Decode(strings.NewReader(c.yaml))
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("error %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			b := cfg.Backup
			if got := b.StateScheduleOrDefault(); got != c.schedule || b.StateDumpDir != c.dir || b.StateDumpSchedule != c.dump {
				t.Errorf("schedule %q dir %q dump %q", got, b.StateDumpDir, b.StateDumpSchedule)
			}
		})
	}
}
