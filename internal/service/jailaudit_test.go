package service

import (
	"context"
	"testing"

	"jailops.net/jailops/internal/sys/jailos"
)

// noJID is a jail table whose running jail has no id yet (jailos.Fake gives every jail one).
type noJID struct{ *jailos.Fake }

func (noJID) Get(_ context.Context, name string) (jailos.Jail, bool, error) {
	return jailos.Jail{Name: name}, true, nil
}

// ps -J 0 lists the processes of the host, not of a jail: a jail without an id is not read.
func TestJailProcessesNeverAsksForJailZero(t *testing.T) {
	s := &Service{}
	s.d.Jails = noJID{jailos.NewFake()}
	s.d.HostExec = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ps" {
			t.Errorf("ps %v", args)
			return []byte("0 1 init\n"), nil
		}
		return nil, nil
	}
	if p := s.jailProcesses(context.Background(), "alpha_web"); p.NotRead == "" || len(p.List) != 0 {
		t.Fatalf("%+v", p)
	}
}
