package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"sort"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"

	"jailops.net/jailops/sdk/api"
)

// Sealed env values (api.SealedPrefix) are encrypted to this host's age recipient, and the plaintext names the project
// the value is for (api.SealedPlaintext). The host key opens every value sealed to it, so the key alone would let a
// project admin who holds a ciphertext meant for another project copy it into a jail of their own and read it there: the
// project line is what binds a value to its jails. A value opens only for a jail of the project it names, or of any
// project when it names api.HostProfileProject (the value of a host profile, which every project may use). The rule
// holds where a spec is written (admission) and where a value is opened (a process started in the jail).

// maxSealed bounds the value of one sealed secret. The project line comes on top of it (maxSealedLine), so a value at
// the bound still opens when its project is renamed to a longer name.
const maxSealed = 64 << 10

// maxSealedLine is the longest project line of a sealed plaintext.
var maxSealedLine = len(api.SealedPlaintext(strings.Repeat("p", api.MaxName), ""))

func isSealed(v string) bool { return strings.HasPrefix(v, api.SealedPrefix) }

// openSealed decrypts a sealed value with the host's identity and returns its plaintext, project line included.
func (s *Service) openSealed(v string) ([]byte, error) {
	if s.d.SecretsIdentity == nil {
		return nil, api.Errorf(api.CodeInvalid, "this host holds no secrets key, so it cannot open sealed values")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, api.SealedPrefix))
	if err != nil {
		return nil, api.Errorf(api.CodeInvalid, "a sealed value is not valid base64")
	}
	// the fleet tool seals armored; a plain binary age file is accepted too
	var src io.Reader = bytes.NewReader(raw)
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
		src = armor.NewReader(src)
	}
	r, err := age.Decrypt(src, s.d.SecretsIdentity)
	if err != nil {
		return nil, api.Errorf(api.CodeInvalid, "a sealed value was not sealed to this host's recipient")
	}
	limit := int64(maxSealed + maxSealedLine)
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, api.Errorf(api.CodeInvalid, "a sealed value is unreadable or too large")
	}
	return b, nil
}

// unsealFor opens a sealed value for a jail of project.
func (s *Service) unsealFor(v, project string) (string, error) {
	b, err := s.openSealed(v)
	if err != nil {
		return "", err
	}
	named, val, ok := api.ParseSealedPlaintext(b)
	if ok && len(val) > maxSealed {
		return "", api.Errorf(api.CodeInvalid, "a sealed value is larger than %d bytes", maxSealed)
	}
	if !ok {
		return "", api.Errorf(api.CodeInvalid, "a sealed value names no project: seal it again for project %q", project).
			WithHint("the plaintext of a sealed value starts with the line \"jailops-project: " + project + "\"; jailops-sync seals it so")
	}
	if named != project && named != api.HostProfileProject {
		// which project it names is not said: that is not the caller's to know
		return "", api.Errorf(api.CodeInvalid, "a sealed value is not for project %q: seal it again for this project", project)
	}
	return val, nil
}

// sealedErr names the env variable in the error of a sealed value.
func sealedErr(k string, err error) error {
	ae := err.(*api.Error)
	return api.Errorf(api.CodeInvalid, "env %s: %s", k, ae.Message).WithHint(ae.Hint)
}

// checkProfileSealed refuses a sealed env value a profile may not give: a host profile serves every project, so its
// values name "host"; a project profile serves the jails of its project, so its values follow their rule.
func (s *Service) checkProfileSealed(project string, spec api.ProfileSpec) error {
	env := map[string]string{}
	for k, v := range spec.Config {
		if n, ok := strings.CutPrefix(k, "env."); ok {
			env[n] = v
		}
	}
	return s.checkSealedEnv(project, env)
}

// checkSealedEnv refuses, at admission, a sealed value this host could not open for a jail of project.
func (s *Service) checkSealedEnv(project string, env map[string]string) error {
	for k, v := range env {
		if !isSealed(v) {
			continue
		}
		if _, err := s.unsealFor(v, project); err != nil {
			return sealedErr(k, err)
		}
	}
	return nil
}

// jailEnv is the environment a process started in a jail of project gets from the jail's spec: its env values with the
// sealed ones opened. Plaintext lives only in the returned slice.
func (s *Service) jailEnv(project string, env map[string]string) ([]string, error) {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		v := env[k]
		if isSealed(v) {
			var err error
			if v, err = s.unsealFor(v, project); err != nil {
				return nil, sealedErr(k, err)
			}
		}
		out = append(out, k+"="+v)
	}
	return out, nil
}

// sealedBoundKey marks, in the database, that the sealed values stored before values named their project are bound.
const sealedBoundKey = "sealed_values_bound"

// bindStoredSealed gives the sealed values stored by a release before sealed values named their project the project they
// are stored in: a jail's env its project, a profile's env the profile's project (HostProfileProject for a host
// profile). It runs once, at the first start of this release, so that what an upgrade finds keeps working: those values
// were readable in their jails before. Any value written since names its project or is refused, and a value that names
// none is never bound later. A value this host cannot open, or a record that cannot be written now (the dataset of a
// locked encrypted jail), stays as it is and is refused when it is used: the log names it, and sealing it again for its
// project mends it.
func (s *Service) bindStoredSealed(ctx context.Context) {
	if s.d.DB == nil || s.d.SecretsIdentity == nil || s.d.SecretsRecipient == "" {
		return
	}
	if _, err := s.d.DB.Meta.Get(ctx, sealedBoundKey); err == nil {
		return
	}
	rcpt, err := age.ParseX25519Recipient(s.d.SecretsRecipient)
	if err != nil {
		s.log.Error("sealed values not bound to their projects: the host's recipient is unreadable", "err", err)
		return
	}
	bind := func(v, project, where string) (string, bool) {
		if !isSealed(v) {
			return v, false
		}
		b, err := s.openSealed(v)
		if err != nil {
			s.log.Warn("a stored sealed value does not open with this host's key; it is refused until it is sealed again", "object", where)
			return v, false
		}
		if _, _, ok := api.ParseSealedPlaintext(b); ok {
			return v, false
		}
		nv, err := sealTo(rcpt, api.SealedPlaintext(project, string(b)))
		if err != nil {
			s.log.Warn("a stored sealed value could not be bound to its project", "object", where, "err", err)
			return v, false
		}
		return nv, true
	}

	s.mu.RLock()
	keys := sortedKeys(s.jails)
	s.mu.RUnlock()
	for _, key := range keys {
		j, err := s.jailSnapshot(key)
		if err != nil {
			continue
		}
		changed := false
		for k, v := range j.Spec.Env {
			if nv, ok := bind(v, j.Metadata.Project, "jail "+key); ok {
				j.Spec.Env[k], changed = nv, true
			}
		}
		if !changed {
			continue
		}
		if err := s.writeJailRecord(ctx, j); err != nil {
			s.log.Warn("the sealed values of a jail could not be bound to its project; they are refused until they are sealed again", "jail", key, "err", err)
			continue
		}
		s.mu.Lock()
		if ent, ok := s.jails[key]; ok {
			ent.jail = j
		}
		s.mu.Unlock()
		s.log.Info("sealed values of a jail bound to its project", "jail", key)
	}

	// A jail or a profile that cannot be written now stays as it is and is not tried again: it is named in the log and
	// refused where it is used. The profiles as a whole must have been read, or nothing is recorded and the next start
	// walks them again (profiles are written with a sealed-value check, so a later walk binds nothing that was refused).
	profs, err := profilesToBind(s)
	if err != nil {
		s.log.Error("the sealed values of profiles could not be bound to their projects; the next start tries again", "err", err)
		return
	}
	for _, o := range profs {
		where := o.Meta.Project + "/" + o.Meta.Name
		changed := false
		for k, v := range o.Spec.Config {
			if !strings.HasPrefix(k, "env.") {
				continue
			}
			if nv, ok := bind(v, o.Meta.Project, "profile "+where); ok {
				o.Spec.Config[k], changed = nv, true
			}
		}
		if !changed {
			continue
		}
		// labels and managed_by stay: only the values change
		if _, err := s.profKind.p(o.Meta.Project).update(ctx, o.Meta.Name, AnyGeneration, o.Meta.Labels, nil, o.Spec); err != nil {
			s.log.Warn("the sealed values of a profile could not be bound to its project; they are refused until they are sealed again", "profile", where, "err", err)
			continue
		}
		s.log.Info("sealed values of a profile bound to its project", "profile", where)
	}
	if err := s.d.DB.Meta.Set(ctx, sealedBoundKey, "1"); err != nil {
		s.log.Warn("could not record that the sealed values are bound", "err", err)
	}
}

// resealFor returns v sealed again for project to when it is a sealed value for project from: a project rename, which a
// global administrator makes, keeps the values of the project opening in its jails. Anything else is returned as it is.
func (s *Service) resealFor(v, from, to string) (string, error) {
	if !isSealed(v) {
		return v, nil
	}
	b, err := s.openSealed(v)
	if err != nil {
		return v, nil // refused where it is used, as before
	}
	named, val, ok := api.ParseSealedPlaintext(b)
	if !ok || named != from {
		return v, nil
	}
	rcpt, err := age.ParseX25519Recipient(s.d.SecretsRecipient)
	if err != nil {
		return "", internal(err)
	}
	return sealTo(rcpt, api.SealedPlaintext(to, val))
}

// profilesToBind lists the profiles of every project for bindStoredSealed (a variable for the tests).
var profilesToBind = func(s *Service) ([]object[api.ProfileSpec], error) { return s.profKind.listAll() }

// sealTo encrypts a plaintext to a recipient as a sealed env value.
func sealTo(r age.Recipient, plaintext []byte) (string, error) {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(plaintext); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return api.SealedPrefix + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}
