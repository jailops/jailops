package service

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"jailops.net/jailops/internal/render"
	"jailops.net/jailops/internal/sys/jailos"
	"jailops.net/jailops/internal/sys/run"
	"jailops.net/jailops/internal/validate"
	"jailops.net/jailops/sdk/api"
)

// Applying a recipe (docs/provisioning.md): the steps of a recipe run in order inside a running FreeBSD jail. Every step
// reads the state it is about and changes only what differs, so a second apply changes nothing. The steps never stop or
// restart the jail, never change its spec, and a failed step stops the run; the steps before it stay, and running the
// recipe again is the way to finish. Before the first step the requirements of the recipe are checked; one that is not met
// ends the apply with nothing done. A dry run reads the same state and changes nothing: it runs none of the recipe's
// commands.

var svcVarRE = regexp.MustCompile(`[^A-Za-z0-9_]`)

// applyRun is the state of one apply.
type applyRun struct {
	s   *Service
	key string
	dry bool
	// sens: the request carries a secret. No command output reaches a result, an error, a log or an operation record.
	sens bool
	root string
	res  api.ApplyResult
	// accounts are the lines of the jail's /etc/passwd and /etc/group, read when a file names an owner.
	passwd, group string
}

// stepOutcome is what a step did.
type stepOutcome struct {
	kind, name, status, detail string
}

// ValidateRecipe checks a rendered recipe as ApplyJail would, without a jail. The error names the step and the field and
// carries no value or file content (validate.Recipe writes none), whatever the request says about secrets.
func (s *Service) ValidateRecipe(req api.RecipeValidateRequest) (api.RecipeValidateResult, error) {
	if err := validate.Recipe(req.Recipe); err != nil {
		return api.RecipeValidateResult{}, err
	}
	return api.RecipeValidateResult{Valid: true, Steps: len(req.Recipe.Steps), Requirements: len(req.Recipe.Requirements)}, nil
}

// ApplyJail runs a recipe in a running FreeBSD jail as an operation.
func (s *Service) ApplyJail(ctx context.Context, name string, req api.ApplyRequest) (api.Operation, error) {
	if err := s.requireHost("applying a recipe"); err != nil {
		return api.Operation{}, err
	}
	if s.d.JailFiles == nil {
		return api.Operation{}, api.Errorf(api.CodeUnsupported, "this daemon has no way to read or write files of jails").WithHint("jailops-priv offers it; run jailopsd with the helper")
	}
	p, key, err := s.jailRef(ctx, name)
	if err != nil {
		return api.Operation{}, err
	}
	j, err := s.jailSnapshot(key)
	if err != nil {
		return api.Operation{}, err
	}
	if s.jailIsLinux(j) {
		return api.Operation{}, api.Errorf(api.CodeUnsupported, "jail %q is a Linux jail: a recipe is for FreeBSD jails", name).WithHint("use jailops exec and jailops cp")
	}
	if err := validate.Recipe(req.Recipe); err != nil {
		return api.Operation{}, err
	}
	return s.Submit(ctx, OpSpec{Action: api.OpJailApply, Description: "Apply a recipe to jail " + name, Locks: []string{jailLock(key)}, Project: p.Meta.Name,
		Resources: map[string][]string{"jails": {"/api/v1/jails/" + name}},
		Run: func(ctx context.Context, h *OpHandle) (any, error) {
			if !s.jailRunning(ctx, key) {
				return nil, api.Errorf(api.CodeBusy, "jail %q is not running; a recipe runs inside it", name).WithHint("start it first")
			}
			a := &applyRun{s: s, key: key, dry: req.DryRun, sens: req.Sensitive, root: s.rootMount(key), res: api.ApplyResult{Jail: name, DryRun: req.DryRun, Steps: []api.ApplyStep{}}}
			if err := a.run(ctx, req.Recipe); err != nil {
				return nil, err
			}
			if !req.DryRun {
				s.emitIn(ctx, p.Meta.Name, "jail-applied", "/api/v1/jails/"+name)
			}
			return a.res, nil
		}})
}

// run runs the steps and stops at the first failure. The error is public (code step_failed): it names the step, the exit
// status of the command and, unless the request is sensitive, the last lines of its output.
func (a *applyRun) run(ctx context.Context, r api.Recipe) error {
	if err := a.requirements(ctx, r.Requirements); err != nil {
		return err
	}
	for i, st := range r.Steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		o, out, err := a.step(ctx, st)
		if err != nil {
			a.res.Steps = append(a.res.Steps, api.ApplyStep{Kind: o.kind, Name: o.name, Status: api.StepFailed})
			var done []string
			for _, d := range a.res.Steps[:len(a.res.Steps)-1] {
				done = append(done, d.Kind+" "+d.Name+" "+d.Status)
			}
			hint := "Nothing is undone: fix the recipe and apply it again."
			if len(done) > 0 {
				hint = "Before it: " + strings.Join(done, "; ") + ". " + hint
			}
			// one line of text: the client does not print a line break of an error
			return &publicError{ae: api.Errorf(api.CodeStepFailed, "step %d of %d failed (%s %s): %s", i+1, len(r.Steps), o.kind, o.name, a.failure(err, out)).WithHint(hint), cause: errors.New("a step failed")}
		}
		a.res.Steps = append(a.res.Steps, api.ApplyStep{Kind: o.kind, Name: o.name, Status: o.status, Detail: o.detail})
	}
	return nil
}

// requirements runs the checks of the recipe, all of them, before the first step. A check is a command in the jail: exit
// status 0 means met. When any is not met the error is public (code requirement_failed) and names each one with the
// exit status of its check; no step has run and nothing is changed. A dry run runs no command of the recipe: it lists
// the requirements as not checked. The output of a check is never shown: only its exit status.
func (a *applyRun) requirements(ctx context.Context, list []api.RecipeRequirement) error {
	var unmet []string
	for _, q := range list {
		if a.dry {
			a.res.Requirements = append(a.res.Requirements, api.ApplyRequirement{Message: q.Message, Status: api.RequirementNotChecked})
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := a.inJail(ctx, 2*time.Minute, q.Check...)
		if err == nil {
			a.res.Requirements = append(a.res.Requirements, api.ApplyRequirement{Message: q.Message, Status: api.RequirementMet})
			continue
		}
		var xe *execError
		why := "the check could not run"
		if errors.As(err, &xe) && xe.code != 0 {
			why = fmt.Sprintf("the check exited with status %d", xe.code)
		}
		unmet = append(unmet, fmt.Sprintf("%s (%s)", q.Message, why))
	}
	if len(unmet) == 0 {
		return nil
	}
	msg := "requirement not met: " + unmet[0]
	if len(unmet) > 1 {
		msg = fmt.Sprintf("%d requirements are not met: %s", len(unmet), strings.Join(unmet, "; "))
	}
	return &publicError{ae: api.Errorf(api.CodeRequirementFailed, "%s", msg).WithHint("No step ran and nothing was changed. Make the jail meet the requirements (a change of the jail or of the host is for the administrator) and apply the recipe again."), cause: errors.New("a requirement is not met")}
}

// failure says why a step failed. A command that ran and failed is its exit status and its output; a request that
// carries a secret gets the exit status only, as the output of a command (psql, cat) may print what it read.
func (a *applyRun) failure(err error, out []byte) string {
	var xe *execError
	if a.sens {
		if errors.As(err, &xe) && xe.code != 0 {
			return fmt.Sprintf("exit status %d (the output is withheld: the recipe carries a secret)", xe.code)
		}
		if errors.As(err, &xe) {
			return "the command could not run (the output is withheld: the recipe carries a secret)"
		}
		var ae *api.Error
		if errors.As(err, &ae) {
			return ae.Message
		}
		return "the step failed (the details are withheld: the recipe carries a secret)"
	}
	text := strings.Join(strings.Split(strings.TrimSpace(tailLines(out, 20)), "\n"), " / ")
	switch {
	case errors.As(err, &xe) && xe.code != 0 && text != "":
		return fmt.Sprintf("exit status %d: %s", xe.code, text)
	case errors.As(err, &xe) && xe.code != 0:
		return fmt.Sprintf("exit status %d", xe.code)
	case text != "":
		return text
	}
	return err.Error()
}

// execError is a command of a step that failed: its exit status (0 when it did not run at all). Its text has no output.
type execError struct {
	code int
	err  error
}

func (e *execError) Error() string {
	if e.code != 0 {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}
func (e *execError) Unwrap() error { return e.err }

// tailLines is the last n lines of b.
func tailLines(b []byte, n int) string {
	l := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(l) > n {
		l = append([]string{"..."}, l[len(l)-n:]...)
	}
	return strings.Join(l, "\n")
}

// step runs one step. out is what a failed command printed.
func (a *applyRun) step(ctx context.Context, st api.RecipeStep) (o stepOutcome, out []byte, err error) {
	switch {
	case st.Package != nil:
		return a.packages(ctx, st.Package)
	case st.File != nil:
		return a.file(ctx, *st.File)
	case st.Dir != nil:
		return a.dir(ctx, *st.Dir)
	case st.Sysrc != nil:
		return a.sysrc(ctx, st)
	case st.Service != nil:
		return a.service(ctx, *st.Service)
	}
	return a.command(ctx, st)
}

// inJail runs argv in the jail with the login PATH: the PATH of the daemon has no /usr/local. A failure is an *execError.
func (a *applyRun) inJail(ctx context.Context, timeout time.Duration, argv ...string) ([]byte, error) {
	if a.s.d.Jails == nil {
		return nil, api.Errorf(api.CodeUnsupported, "this daemon cannot run commands in jails")
	}
	res, err := a.s.d.Jails.Exec(ctx, a.key, jailos.ExecOpts{Argv: append([]string{"/usr/bin/env", "PATH=" + ShellPATH}, argv...), Timeout: timeout})
	out := append(append([]byte(nil), res.Stdout...), res.Stderr...)
	if err != nil {
		return out, &execError{code: res.ExitCode, err: err}
	}
	return out, nil
}

// pkg runs a package command of the host for the jail (the host's pkg works in the jail with -j). A failure is an *execError.
func (a *applyRun) pkg(ctx context.Context, timeout time.Duration, argv ...string) ([]byte, error) {
	host := append([]string{argv[0], "-j", a.key}, argv[1:]...)
	res, err := a.s.d.Run.Run(ctx, run.Cmd{Name: host[0], Args: host[1:], Timeout: timeout})
	out := append(append([]byte(nil), res.Stdout...), res.Stderr...)
	if err != nil {
		return out, &execError{code: res.ExitCode, err: err}
	}
	return out, nil
}

func (a *applyRun) packages(ctx context.Context, names []string) (stepOutcome, []byte, error) {
	o := stepOutcome{kind: "package", name: strings.Join(names, " ")}
	// the host's pkg works in the jail (-j): a minimal jail needs no package tool of its own
	out, err := a.pkg(ctx, 2*time.Minute, "pkg", "query", "%n")
	if err != nil {
		return o, out, err
	}
	have := strings.Fields(string(out))
	var missing []string
	for _, n := range names {
		if !slices.Contains(have, n) && !slices.Contains(missing, n) {
			missing = append(missing, n)
		}
	}
	if len(missing) == 0 {
		o.status = api.StepUnchanged
		return o, nil, nil
	}
	o.detail = "install " + strings.Join(missing, " ")
	if a.dry {
		o.status = api.StepWouldChange
		return o, nil, nil
	}
	for len(missing) > 0 {
		n := min(len(missing), pkgUpgradeChunk)
		if out, err := a.pkg(ctx, 30*time.Minute, append([]string{"pkg", "install", "-y"}, missing[:n]...)...); err != nil {
			return o, out, err
		}
		missing = missing[n:]
	}
	o.status, o.detail = api.StepChanged, strings.Replace(o.detail, "install ", "installed ", 1)
	return o, nil, nil
}

// readRoot reads a file of the jail root through the host; a missing file is "" and false.
func (a *applyRun) jailText(ctx context.Context, rel string) (string, bool, error) {
	b, _, ok, err := a.readFile(ctx, rel)
	return string(b), ok, err
}

// readFile returns the content and the tar header (mode, owner) of the regular file at rel (no leading slash); ok is
// false when nothing is there. A path that is not a regular file is returned with its header and a nil body.
func (a *applyRun) readFile(ctx context.Context, rel string) ([]byte, *tar.Header, bool, error) {
	f := a.s.d.JailFiles
	st, err := f.JailStat(ctx, JailStatReq{Jail: a.key, Root: a.root, Path: rel})
	if err != nil {
		return nil, nil, false, err
	}
	if st.Type == api.FileTypeNone {
		return nil, nil, false, nil
	}
	switch st.Type {
	case api.FileTypeFile:
	case api.FileTypeDir:
		m, _ := strconv.ParseUint(st.Mode, 8, 32)
		return nil, &tar.Header{Typeflag: tar.TypeDir, Mode: int64(m), Uid: st.Uid, Gid: st.Gid}, true, nil
	case api.FileTypeSymlink:
		return nil, &tar.Header{Typeflag: tar.TypeSymlink}, true, nil
	default:
		return nil, &tar.Header{Typeflag: tar.TypeFifo}, true, nil
	}
	if st.Size > validate.RecipeFileMax {
		return nil, &tar.Header{Typeflag: tar.TypeReg, Size: st.Size}, true, nil
	}
	var buf bytes.Buffer
	if _, err := f.JailGet(ctx, JailGetReq{Jail: a.key, Root: a.root, Path: rel, Preserve: true, MaxBytes: validate.RecipeFileMax + 1<<10}, &buf); err != nil {
		return nil, nil, false, err
	}
	tr := tar.NewReader(&buf)
	h, err := tr.Next()
	if err != nil {
		return nil, nil, false, err
	}
	b, err := io.ReadAll(tr)
	return b, h, true, err
}

// account resolves a user or group name of a file to its number through the jail's own /etc/passwd or /etc/group.
func (a *applyRun) account(ctx context.Context, name string, group bool) (int, error) {
	if n, err := strconv.Atoi(name); err == nil {
		return n, nil
	}
	file, col := &a.passwd, 2
	rel, what := "etc/passwd", "user"
	if group {
		file, col, rel, what = &a.group, 2, "etc/group", "group"
	}
	find := func() (int, bool) {
		for _, l := range strings.Split(*file, "\n") {
			f := strings.Split(l, ":")
			if len(f) > col && f[0] == name {
				if n, err := strconv.Atoi(f[col]); err == nil {
					return n, true
				}
			}
		}
		return 0, false
	}
	read := func() error {
		t, _, err := a.jailText(ctx, rel)
		*file = t + "\n"
		return err
	}
	// the file is read when it is first needed; a miss in one read earlier reads it once more, as a step before this one
	// (a package, a run) may have created the account since
	fresh := *file == ""
	if fresh {
		if err := read(); err != nil {
			return 0, err
		}
	}
	if n, ok := find(); ok {
		return n, nil
	}
	if !fresh {
		if err := read(); err != nil {
			return 0, err
		}
		if n, ok := find(); ok {
			return n, nil
		}
	}
	return 0, fmt.Errorf("the jail has no %s %q (a run step before this one can create it)", what, name)
}

// owners resolves the owner and group a step names to numbers through the jail's own files. Without a name an existing
// file or directory keeps its owner and a new one is root:wheel (0:0). A dry run goes on when a name does not exist yet
// (a run step may create it): ownerGap says so.
func (a *applyRun) owners(ctx context.Context, owner, group string, exists bool, hdr *tar.Header) (uid, gid int, ownerGap string, err error) {
	if exists && owner == "" {
		uid = hdr.Uid
	}
	if exists && group == "" {
		gid = hdr.Gid
	}
	for _, x := range []struct {
		name  string
		group bool
		to    *int
	}{{owner, false, &uid}, {group, true, &gid}} {
		if x.name == "" {
			continue
		}
		n, err := a.account(ctx, x.name, x.group)
		if err != nil {
			if !a.dry {
				return 0, 0, "", err
			}
			ownerGap = err.Error()
			continue
		}
		*x.to = n
	}
	return uid, gid, ownerGap, nil
}

func (a *applyRun) file(ctx context.Context, f api.RecipeFile) (stepOutcome, []byte, error) {
	o := stepOutcome{kind: "file", name: f.Path}
	want := []byte(*f.Content)
	modeText := f.Mode
	if modeText == "" {
		modeText = "0644"
	}
	m, _ := strconv.ParseUint(modeText, 8, 32)
	mode := int64(m & 0o777)
	rel := strings.TrimPrefix(f.Path, "/")
	cur, hdr, exists, err := a.readFile(ctx, rel)
	if err != nil {
		return o, nil, err
	}
	switch {
	case exists && hdr.Typeflag == tar.TypeDir:
		return o, nil, fmt.Errorf("%s is a directory", f.Path)
	case exists && hdr.Typeflag == tar.TypeSymlink:
		return o, nil, fmt.Errorf("%s is a symbolic link: a file step does not follow it; replace it with a run step or name the real path", f.Path)
	case exists && hdr.Typeflag != tar.TypeReg:
		return o, nil, fmt.Errorf("%s is not a regular file", f.Path)
	}
	uid, gid, ownerGap, err := a.owners(ctx, f.Owner, f.Group, exists, hdr)
	if err != nil {
		return o, nil, err
	}
	var why []string
	switch {
	case !exists:
		why = append(why, "new file")
	default:
		if !bytes.Equal(cur, want) {
			why = append(why, "content")
		}
		if int64(hdr.Mode)&0o777 != mode {
			why = append(why, "mode")
		}
		if hdr.Uid != uid || hdr.Gid != gid {
			why = append(why, "owner")
		}
	}
	if ownerGap != "" {
		why = append(why, "owner not resolved yet")
	}
	if len(why) == 0 {
		o.status = api.StepUnchanged
		return o, nil, nil
	}
	o.detail = strings.Join(why, ", ")
	if a.dry {
		o.status = api.StepWouldChange
		return o, nil, nil
	}
	if err := a.putFile(ctx, f.Path, want, mode, uid, gid); err != nil {
		return o, nil, err
	}
	o.status = api.StepChanged
	return o, nil, nil
}

// dir makes the directory of a dir step. It is never recursive: the parents that are missing are made root:wheel 0755,
// and a directory that exists is changed only in the mode, owner and group the step names.
func (a *applyRun) dir(ctx context.Context, d api.RecipeDir) (stepOutcome, []byte, error) {
	o := stepOutcome{kind: "dir", name: d.Path}
	rel := strings.TrimPrefix(d.Path, "/")
	_, hdr, exists, err := a.readFile(ctx, rel)
	if err != nil {
		return o, nil, err
	}
	switch {
	case exists && hdr.Typeflag == tar.TypeSymlink:
		return o, nil, fmt.Errorf("%s is a symbolic link: a dir step does not follow it", d.Path)
	case exists && hdr.Typeflag != tar.TypeDir:
		return o, nil, fmt.Errorf("%s exists and is not a directory", d.Path)
	}
	mode := int64(0o755)
	if d.Mode != "" {
		m, _ := strconv.ParseUint(d.Mode, 8, 32)
		mode = int64(m & 0o777)
	} else if exists {
		mode = int64(hdr.Mode) & 0o777
	}
	uid, gid, ownerGap, err := a.owners(ctx, d.Owner, d.Group, exists, hdr)
	if err != nil {
		return o, nil, err
	}
	var why []string
	if !exists {
		why = append(why, "new directory")
	} else {
		if int64(hdr.Mode)&0o777 != mode {
			why = append(why, "mode")
		}
		if hdr.Uid != uid || hdr.Gid != gid {
			why = append(why, "owner")
		}
	}
	if ownerGap != "" {
		why = append(why, "owner not resolved yet")
	}
	if len(why) == 0 {
		o.status = api.StepUnchanged
		return o, nil, nil
	}
	o.detail = strings.Join(why, ", ")
	if a.dry {
		o.status = api.StepWouldChange
		return o, nil, nil
	}
	// a tar stream of one directory entry: the extractor makes it when it is missing and sets mode and owner either way
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: path.Base(d.Path) + "/", Mode: mode, Uid: uid, Gid: gid, ModTime: a.s.now()}); err != nil {
		return o, nil, err
	}
	if err := tw.Close(); err != nil {
		return o, nil, err
	}
	if _, err := a.s.d.JailFiles.JailPut(ctx, JailPutReq{Jail: a.key, Root: a.root, Path: strings.TrimPrefix(path.Dir(d.Path), "/"), Mkdir: true, Preserve: true, MaxBytes: validate.RecipeFileMax}, &buf); err != nil {
		return o, nil, err
	}
	o.status = api.StepChanged
	return o, nil, nil
}

// putFile writes the regular file at the jail path p (with a leading slash). The final mode and owner are set on the
// temporary file before it is renamed: no moment shows the content with other rights.
func (a *applyRun) putFile(ctx context.Context, p string, content []byte, mode int64, uid, gid int) error {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: path.Base(p), Mode: mode, Uid: uid, Gid: gid, Size: int64(len(content)), ModTime: a.s.now()}); err != nil {
		return err
	}
	if _, err := tw.Write(content); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	_, err := a.s.d.JailFiles.JailPut(ctx, JailPutReq{Jail: a.key, Root: a.root, Path: strings.TrimPrefix(path.Dir(p), "/"), Mkdir: true, Preserve: true, MaxBytes: validate.RecipeFileMax + 1<<10}, &buf)
	return err
}

// rcFile reads one of the rc.conf style files of the jail's /etc: its text, and its header (mode, owner) when it exists.
func (a *applyRun) rcFile(ctx context.Context, name string) (string, *tar.Header, error) {
	b, hdr, ok, err := a.readFile(ctx, "etc/"+name)
	if err != nil {
		return "", nil, fmt.Errorf("read /etc/%s: %w", name, err)
	}
	if ok && hdr.Typeflag != tar.TypeReg {
		return "", nil, fmt.Errorf("/etc/%s is not a regular file", name)
	}
	if !ok {
		hdr = nil
	}
	return string(b), hdr, nil
}

// setRc sets the variables of vars that differ in the file and says which. rcNo/rcYes forms of a boolean are compared by
// the rc scripts' own rule (checkyesno), the others by text.
func (a *applyRun) setRc(ctx context.Context, name string, vars []render.RcVar, same func(v render.RcVar, cur string, ok bool) bool) ([]string, error) {
	cur, hdr, err := a.rcFile(ctx, name)
	if err != nil {
		return nil, err
	}
	var change []render.RcVar
	var names []string
	for _, v := range vars {
		c, ok := render.RcConfGet(cur, v.Name)
		if !same(v, c, ok) {
			change = append(change, v)
			names = append(names, v.Name+"="+v.Value)
		}
	}
	if len(change) == 0 || a.dry {
		return names, nil
	}
	next, err := render.RcConfSet(cur, change)
	if err != nil {
		return nil, err
	}
	// an existing file keeps its mode and owner (a recipe may have made it private)
	mode, uid, gid := int64(0o644), 0, 0
	if hdr != nil {
		mode, uid, gid = int64(hdr.Mode)&0o777, hdr.Uid, hdr.Gid
	}
	return names, a.putFile(ctx, "/etc/"+name, []byte(next), mode, uid, gid)
}

func (a *applyRun) sysrc(ctx context.Context, st api.RecipeStep) (stepOutcome, []byte, error) {
	file := st.In
	if file == "" {
		file = "rc.conf"
	}
	o := stepOutcome{kind: "sysrc", name: file}
	var vars []render.RcVar
	for _, k := range sortedKeys(st.Sysrc) {
		vars = append(vars, render.RcVar{Name: k, Value: st.Sysrc[k]})
	}
	names, err := a.setRc(ctx, file, vars, func(v render.RcVar, cur string, ok bool) bool { return ok && cur == v.Value })
	return a.rcOutcome(o, names), nil, err
}

// rcOutcome turns the list of variables a step changed (or would change) into its outcome.
func (a *applyRun) rcOutcome(o stepOutcome, names []string) stepOutcome {
	switch {
	case len(names) == 0:
		o.status = api.StepUnchanged
	case a.dry:
		o.status, o.detail = api.StepWouldChange, strings.Join(names, " ")
	default:
		o.status, o.detail = api.StepChanged, strings.Join(names, " ")
	}
	return o
}

// yes and no are the words checkyesno of rc.subr takes, in any case.
func rcBool(v string) (val, ok bool) {
	switch strings.ToLower(v) {
	case "yes", "true", "on", "1":
		return true, true
	case "no", "false", "off", "0":
		return false, true
	}
	return false, false
}

// service reads whether the daemon runs before it changes anything, and starts and stops it with the one* forms of
// rc.d, which do not look at NAME_enable: rc.subr answers start of a service whose rcvar is off, and stop of one that
// does not run, with "Cannot 'start' ..." and exit status 0, and does nothing. So running is the process, whatever
// enabled says, and a dry run decides from the same read.
func (a *applyRun) service(ctx context.Context, sv api.RecipeService) (stepOutcome, []byte, error) {
	o := stepOutcome{kind: "service", name: sv.Name}
	var running bool
	if sv.Running != nil {
		// the one question put to the jail by a dry run too: a read-only query of the rc script. Only its exit status
		// says "not running"; a call that could not ask (cancelled, timed out, jexec failed, killed: no exit status
		// above 0) fails the step, or a running service would pass for a stopped one.
		_, err := a.inJail(ctx, time.Minute, "service", sv.Name, "onestatus")
		var xe *execError
		switch {
		case err == nil:
			running = true
		case errors.As(err, &xe) && xe.code > 0:
		default:
			return o, nil, err
		}
	}
	var did []string
	if sv.Enabled != nil {
		v := render.RcVar{Name: svcVarRE.ReplaceAllString(sv.Name, "_") + "_enable", Value: "NO"}
		if *sv.Enabled {
			v.Value = "YES"
		}
		names, err := a.setRc(ctx, "rc.conf", []render.RcVar{v}, func(v render.RcVar, cur string, ok bool) bool {
			b, isBool := rcBool(cur)
			return ok && isBool && b == (v.Value == "YES")
		})
		if err != nil {
			return o, nil, err
		}
		if len(names) > 0 {
			did = append(did, map[bool]string{true: "enabled", false: "disabled"}[*sv.Enabled])
		}
	}
	if sv.Running != nil && running != *sv.Running {
		verb, argv := "started", []string(nil)
		if *sv.Running {
			// through the fixed wrapper that keeps a daemon the rc script starts off the exec's pipes
			var err error
			if argv, err = serviceStartArgv(sv.Name); err != nil {
				return o, nil, err
			}
		} else {
			verb, argv = "stopped", []string{"service", sv.Name, "onestop"}
		}
		did = append(did, verb)
		if !a.dry {
			if out, err := a.inJail(ctx, 10*time.Minute, argv...); err != nil {
				o.detail = strings.Join(did[:len(did)-1], ", ")
				return o, out, err
			}
		}
	}
	switch {
	case len(did) == 0:
		o.status = api.StepUnchanged
	case a.dry:
		o.status, o.detail = api.StepWouldChange, strings.Join(did, ", ")
	default:
		o.status, o.detail = api.StepChanged, strings.Join(did, ", ")
	}
	return o, nil, nil
}

func (a *applyRun) command(ctx context.Context, st api.RecipeStep) (stepOutcome, []byte, error) {
	o := stepOutcome{kind: "run", name: runLabel(st.Run)}
	guarded := st.Creates != "" || st.Unless != nil
	if st.Creates != "" {
		stat, err := a.s.d.JailFiles.JailStat(ctx, JailStatReq{Jail: a.key, Root: a.root, Path: strings.TrimPrefix(st.Creates, "/")})
		if err != nil {
			return o, nil, err
		}
		if stat.Type != api.FileTypeNone {
			o.status, o.detail = api.StepSkipped, "creates "+st.Creates+" exists"
			return o, nil, nil
		}
	}
	if a.dry {
		switch {
		case st.Unless != nil:
			o.status, o.detail = api.StepWouldCheck, "unless "+strings.Join(st.Unless, " ")
		case guarded:
			o.status = api.StepWouldChange
		default:
			o.status, o.detail = api.StepWouldExecute, "no guard"
		}
		return o, nil, nil
	}
	if st.Unless != nil {
		if _, err := a.inJail(ctx, 5*time.Minute, st.Unless...); err == nil {
			o.status, o.detail = api.StepSkipped, "unless "+strings.Join(st.Unless, " ")
			return o, nil, nil
		}
	}
	if out, err := a.inJail(ctx, 30*time.Minute, st.Run...); err != nil {
		return o, out, err
	}
	o.status = api.StepChanged
	if !guarded {
		o.status, o.detail = api.StepExecuted, "no guard"
	}
	return o, nil, nil
}

// runLabel is how a run step is named in a report: its argv on one line. A script in the argv (sh -c "...") spans many
// lines and would repeat in full on every line of every report: the label stops at the first line and says so.
func runLabel(argv []string) string {
	l := strings.Join(argv, " ")
	if i := strings.IndexByte(l, '\n'); i >= 0 {
		l = l[:i] + " ..."
	}
	const max = 120
	if len(l) > max {
		l = l[:max] + "..."
	}
	return l
}
