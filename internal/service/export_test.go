package service

import (
	"context"
	"errors"
	"time"

	"jailops.net/jailops/internal/state"
	"jailops.net/jailops/internal/validate"
	"jailops.net/jailops/sdk/api"
)

// SetRenameCrash makes the next renames stop at step n as if the daemon died there (0 never).
func SetRenameCrash(s *Service, n int) { s.renameCrashAt = n }

// SetPolicyRaw stores the spec of a firewall policy as it is, without the validation of the API: what a policy that was
// stored without its defaults looks like.
func SetPolicyRaw(s *Service, project, name string, spec api.FirewallPolicySpec) error {
	_, err := s.polKind.p(project).update(context.Background(), name, AnyGeneration, nil, nil, spec)
	return err
}

// SetProfileRaw stores the spec of a profile as it is, without the checks of the API: a profile that an earlier release
// stored with a policy that does not exist.
func SetProfileRaw(s *Service, project, name string, spec api.ProfileSpec) error {
	o, err := s.profKind.p(project).get(name)
	if err != nil {
		return err
	}
	_, err = s.profKind.p(project).update(context.Background(), name, AnyGeneration, o.Meta.Labels, nil, spec)
	return err
}

// SetMandatoryRaw stores the mandatory policies of a project without the checks of the API: a project that made a
// policy mandatory while a jail still named it.
func SetMandatoryRaw(s *Service, project string, policies []string) error {
	o, err := s.projKind.get(project)
	if err != nil {
		return err
	}
	spec := o.Spec
	spec.FirewallPolicies = policies
	_, err = s.projKind.update(context.Background(), project, AnyGeneration, nil, nil, spec)
	return err
}

// RenderJail renders the anchor of a jail the way the reconcile loop and the start hooks do.
func RenderJail(s *Service, project, name string) error {
	key, err := validate.QualifiedName(project, name)
	if err != nil {
		return err
	}
	j, err := s.jailSnapshot(key)
	if err != nil {
		return err
	}
	refs, err := s.allRefs(project)
	if err != nil {
		return err
	}
	_, err = s.buildJail(context.Background(), j, refs)
	return err
}

// SetManagedPolicy stores a firewall policy that something else manages, as the fleet sync does.
func SetManagedPolicy(s *Service, project, name, managedBy string, spec api.FirewallPolicySpec) error {
	_, err := s.polKind.p(project).create(context.Background(), api.ObjectMeta{Name: name, ManagedBy: managedBy}, spec)
	return err
}

// SetHostDirTimeouts shortens how long a read and a probe wait for a host directory that does not answer, and returns
// what puts them back.
func SetHostDirTimeouts(read, probe time.Duration) func() {
	r, p := hostDirReadTimeout.Load(), hostDirProbeTimeout.Load()
	hostDirReadTimeout.Store(int64(read))
	hostDirProbeTimeout.Store(int64(probe))
	return func() { hostDirReadTimeout.Store(r); hostDirProbeTimeout.Store(p) }
}

// HoldForTest holds a jail the way an app installation does and returns what lets it go.
func HoldForTest(s *Service, key, what string) (func(), error) {
	return s.holdJailFor(key, what)
}

// ApplyForwards is applyForwards: the forwards a load took out of policies and profiles, given to the jails that used them.
func (s *Service) ApplyForwards(ctx context.Context, fws []state.MigratedForward) error {
	return s.applyForwards(ctx, fws)
}

// ReportImageAliases is reportImageAliases, and ImageDataset the dataset of an image on the default pool.
func (s *Service) ReportImageAliases(ctx context.Context, refs []state.MigratedImageRef) {
	s.reportImageAliases(ctx, refs)
}

func (s *Service) ImageDataset(image string) string {
	return s.imageManagers()[0].Layout.ImageDS(image)
}

// SetTopCallTimeout shortens the time one reading of `jailops top` may take and returns what it was.
func SetTopCallTimeout(d time.Duration) time.Duration {
	old := topCallTimeout
	topCallTimeout = d
	return old
}

// LockJailForTest takes the lock of a jail the way an operation does and returns what lets it go.
func LockJailForTest(s *Service, key string) (func(), error) {
	return s.locks.tryLock("test operation", jailLock(key))
}

// ThickPorts is the ports part an in-place upgrade of the jail would plan: the pending packages, whether the jail has
// no ports packages at all, and the warning.
func ThickPorts(s *Service, ctx context.Context, key string, dryRun bool) (pending []string, none bool, warn string) {
	j, err := s.getByKey(ctx, key)
	if err != nil {
		return nil, false, err.Error()
	}
	p, w := s.thickPorts(ctx, key, j, dryRun)
	if p == nil {
		return nil, false, w
	}
	return p.Pending, p.None, w
}

// HostDirAdmission runs the admission of host-directory attachments.
func HostDirAdmission(s *Service, ctx context.Context, project string, now, was []api.VolumeAttach) error {
	return s.hostDirAdmission(ctx, project, now, was)
}

// SetShellFormat sets the format number in the prompt record of a jail (0: a record an earlier release wrote).
func SetShellFormat(s *Service, key string, format int) {
	m := s.shellMark(key)
	m.Format = format
	s.setShellMark(key, m)
}

// SetBackupAdmin wires the key and run side of the backup service, as a daemon with a backup section does.
func SetBackupAdmin(s *Service, a BackupAdmin) { s.d.BackupAdmin = a }

// SetPromptColor sets jails.prompt_color of the daemon's configuration.
func SetPromptColor(s *Service, c int) { s.d.JailPromptColor = c }

// SetJailDefaults sets jails.shell and jails.prompt of the daemon's configuration.
func SetJailDefaults(s *Service, shell, prompt string) { s.d.JailShell, s.d.JailPrompt = shell, prompt }

// DoctorPrompt runs the doctor's check of the prompt files of running jails alone.
func DoctorPrompt(s *Service, ctx context.Context) []api.DoctorCheck {
	c := &checkSet{}
	s.doctorPrompt(ctx, c)
	return c.list
}

// SetDBIntegrityCheck replaces the database integrity check of doctor and returns what restores it.
func SetDBIntegrityCheck(f func(ctx context.Context) ([]string, error)) (restore func()) {
	old := dbIntegrityCheck
	dbIntegrityCheck = func(ctx context.Context, _ *Service) ([]string, error) { return f(ctx) }
	return func() { dbIntegrityCheck = old }
}

// WriteJailRecord stores the record of a jail as it is, without admission: what an earlier release stored.
func WriteJailRecord(s *Service, j api.Jail) error { return s.writeJailRecord(context.Background(), j) }

// ForgetSealedBound makes the next start bind the stored sealed values, as the first start of this release does.
func ForgetSealedBound(s *Service) error {
	return s.d.DB.Meta.Delete(context.Background(), sealedBoundKey)
}

// FailProfileListing makes the listing of profiles at the binding of sealed values fail; restore undoes it.
func FailProfileListing() (restore func()) {
	old := profilesToBind
	profilesToBind = func(*Service) ([]object[api.ProfileSpec], error) { return nil, errors.New("state unreadable") }
	return func() { profilesToBind = old }
}

// SealedBound reports whether the binding of the stored sealed values is recorded as done.
func SealedBound(s *Service) bool {
	_, err := s.d.DB.Meta.Get(context.Background(), sealedBoundKey)
	return err == nil
}

// HoldAsDaemonWork takes a lock the way the reconcile pass does: an operation a caller asks for waits for it.
func HoldAsDaemonWork(s *Service, key string) (func(), error) {
	return s.locks.tryLock("reconcile", key)
}

// VolumeLockKey and JailLockKey are the lock keys of a volume and of a jail.
func VolumeLockKey(project, name string) string { return volumeLock(project, name) }
func JailLockKey(key string) string             { return jailLock(key) }
func StorageLockKey(name string) string         { return storageLock(name) }

// RecreateVolumeRecord deletes the object of a volume and stores a new one of the same name and spec (a new UUID), without
// touching its dataset and without its lock: what a delete and create under the same name leaves.
func RecreateVolumeRecord(s *Service, project, name string) error {
	ks := s.volKind.p(project)
	o, err := ks.get(name)
	if err != nil {
		return err
	}
	if err := ks.delete(context.Background(), name, AnyGeneration); err != nil {
		return err
	}
	_, err = ks.create(context.Background(), api.ObjectMeta{Name: name}, o.Spec)
	return err
}

// SetJailUUID gives the jail of key another UUID: what a delete and create under the same name leaves.
func SetJailUUID(s *Service, key, uuid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jails[key].jail.Metadata.UUID = uuid
}
