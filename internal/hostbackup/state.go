package hostbackup

import (
	"context"

	"jailops.net/jailops/sdk/api"
)

// RunState backs up the state bundle of the host now, outside its schedule, to the default repository. It returns
// one Run per target; a failed upload is a Run with OK false, not an error. Without a StateSource it answers
// api.CodeUnsupported.
func (s *Service) RunState(ctx context.Context) ([]Run, error) {
	j, ok := s.stateJail()
	if !ok {
		return nil, api.Errorf(api.CodeUnsupported, "this daemon has no source for the state of the host")
	}
	res, err := s.BackupJail(ctx, j, CaptureOptions{Policy: StatePolicy})
	if res != nil && len(res.Targets) > 0 {
		out := make([]Run, 0, len(res.Targets))
		for _, t := range res.Targets {
			out = append(out, t.Run)
		}
		return out, nil
	}
	if err == nil {
		return nil, nil
	}
	if api.IsCode(err, api.CodeBusy) || api.IsCode(err, api.CodeUnsupported) {
		return nil, err
	}
	now := s.now()
	return []Run{{ID: s.newID("run"), Kind: RunBackup, Policy: StatePolicy, Jail: j.Name, JailUUID: j.UUID, Started: now, Finished: now,
		Error: err.Error(), Code: errCode(err)}}, nil
}
