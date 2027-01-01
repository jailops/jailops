package fake

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
)

import "jailops.net/jailops/sdk/api"

// kind is the generic CRUD implementation of one resource collection.
type kind[T any] struct {
	s      *Server
	plural string // "jails"
	base   string // "/api/v1/jails"
	action string // "jail" in lifecycle actions
	scope  api.Scope
	items  map[string]*T
	meta   func(*T) *api.ObjectMeta

	keep         func(dst, old *T)            // copy server-owned fields (status) on update
	validate     func(obj, old *T) *api.Error // read-only checks
	assign       func(obj, old *T) *api.Error // mutating step (IPAM, defaults), runs where the object is stored
	beforeDelete func(obj *T) *api.Error
	onDelete     func(obj *T)
	decorate     func(obj *T) // fills computed status on copies
	created      func(obj *T) // fills what only the answer of a create carries (warnings), on that copy

	asyncCreate, asyncDelete bool
	readonly, noCreate       bool
	// noUpdate leaves out PUT and PATCH (tokens are created and revoked, never edited).
	noUpdate bool

	// scoped kinds are stored per project (key "<project>/<name>").
	scoped bool
	// crossProject kinds are host-wide but carry a project in their metadata
	// (backups); ?project= narrows their lists.
	crossProject bool
	// everyProject names the objects a ?project= filter does not hide (the state of the host belongs to no project)
	everyProject func(o *T) bool
	// visible hides objects from a caller (not_found); nil shows all.
	visible func(rc *reqInfo, obj *T) bool
	// listed narrows a list (not a get): the networks and storage of the selected project, unless ?all=true.
	listed func(rc *reqInfo, all bool, obj *T) bool
	// guard vets a write by the request's identity.
	guard func(rc *reqInfo, obj *T, verb string) *api.Error
	// intercept may answer a GET itself; it reports whether it did.
	intercept func(w http.ResponseWriter, r *http.Request) bool
	// after runs after an object is stored (create or update), s.mu held.
	after func(obj *T)
	// expand answers GET ?expanded=true.
	expand func(obj *T) any
}

// key is the map key of a name in the project of the request.
func (k *kind[T]) key(r *http.Request, name string) string {
	if !k.scoped {
		return name
	}
	return k.s.info(r).project + "/" + name
}

func (k *kind[T]) keyIn(project, name string) string {
	if !k.scoped {
		return name
	}
	return project + "/" + name
}

// find resolves a path name to a stored object under s.mu.
func (k *kind[T]) find(r *http.Request, name string) (string, *T) {
	key := k.key(r, name)
	o := k.items[key]
	if o != nil && k.visible != nil && !k.visible(k.s.info(r), o) {
		return key, nil
	}
	return key, o
}

// proj is the project events and operations of obj belong to.
func (k *kind[T]) proj(obj *T) string {
	if k.scoped {
		return k.meta(obj).Project
	}
	return ""
}

func newKind[T any](s *Server, plural, action string, scope api.Scope, meta func(*T) *api.ObjectMeta) *kind[T] {
	return &kind[T]{s: s, plural: plural, base: "/api/v1/" + plural, action: action, scope: scope, items: map[string]*T{}, meta: meta}
}

func clone[T any](v *T) T {
	var out T
	b, _ := json.Marshal(v)
	_ = json.Unmarshal(b, &out)
	return out
}

func etagOf(m *api.ObjectMeta) string { return api.ETag(m.UUID, m.Generation) }

type reply struct {
	status int
	meta   any
	hdr    map[string]string
	err    *api.Error
	op     *api.Operation
}

func (s *Server) respond(w http.ResponseWriter, r reply) {
	for k, v := range r.hdr {
		w.Header().Set(k, v)
	}
	switch {
	case r.err != nil:
		writeErr(w, r.err)
	case r.op != nil:
		raw, _ := json.Marshal(r.op)
		w.Header().Set("Location", "/api/v1/operations/"+r.op.ID)
		writeJSON(w, http.StatusAccepted, api.Response{Type: api.ResponseAsync, Status: "Operation created",
			StatusCode: 202, Operation: "/api/v1/operations/" + r.op.ID, Metadata: raw})
	default:
		writeSync(w, r.status, r.meta)
	}
}

func (k *kind[T]) register(mux muxer) {
	mux("GET "+k.base, k.list)
	mux("GET "+k.base+"/{name}", k.get)
	mux("DELETE "+k.base+"/{name}", k.del)
	if k.readonly {
		return
	}
	if !k.noCreate {
		mux("POST "+k.base, k.create)
	}
	if k.noUpdate {
		return
	}
	mux("PUT "+k.base+"/{name}", k.put)
	mux("PATCH "+k.base+"/{name}", k.patch)
}

// validName is the rule of the daemon for every name a user chooses (api.NamePattern, at most api.MaxName characters).
func validName(n string) bool { return api.IsName(n, api.MaxName) }

// validSnapshotName is the rule of the daemon for the name of a snapshot a user chooses: the name rule, at most 64
// characters, and not "jo-" in front (the names JailOps takes itself).
func validSnapshotName(n string) bool { return api.IsName(n, 64) && !strings.HasPrefix(n, "jo-") }

// checkObject runs the checks the daemon runs on every object it stores: the labels, and the comment and notes of the
// specification.
func checkObject(m *api.ObjectMeta, obj any) *api.Error {
	if err := api.ValidLabels(m.Labels); err != nil {
		return apiError(err)
	}
	v := reflect.ValueOf(obj)
	for v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	f := v.FieldByName("Spec")
	if !f.IsValid() {
		return nil
	}
	spec := f.Interface()
	if err := api.CheckComment(spec); err != nil {
		return apiError(err)
	}
	if err := api.CheckNotes(spec); err != nil {
		return apiError(err)
	}
	return nil
}

func (k *kind[T]) list(w http.ResponseWriter, r *http.Request) {
	want := map[string]string{}
	for _, l := range r.URL.Query()["label"] {
		kk, v, _ := strings.Cut(l, "=")
		want[kk] = v
	}
	rc := k.s.info(r)
	k.s.mu.Lock()
	names := make([]string, 0, len(k.items))
	for n := range k.items {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []T{}
	for _, n := range names {
		o := k.items[n]
		m := k.meta(o)
		if k.scoped && m.Project != rc.project {
			continue
		}
		if k.crossProject {
			if q := r.URL.Query().Get("project"); q != "" && projectOr(m.Project) != q && (k.everyProject == nil || !k.everyProject(o)) {
				continue
			}
		}
		if k.visible != nil && !k.visible(rc, o) {
			continue
		}
		if k.listed != nil && !k.listed(rc, r.URL.Query().Get("all") == "true", o) {
			continue
		}
		labels := m.Labels
		match := true
		for kk, v := range want {
			if lv, ok := labels[kk]; !ok || lv != v {
				match = false
			}
		}
		if match {
			c := clone(o)
			if k.decorate != nil {
				k.decorate(&c)
			}
			out = append(out, c)
		}
	}
	k.s.mu.Unlock()
	k.s.respond(w, reply{status: 200, meta: out})
}

func (k *kind[T]) get(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if k.intercept != nil && k.intercept(w, r) {
		return
	}
	k.s.mu.Lock()
	_, o := k.find(r, name)
	var c T
	var tag string
	if o != nil {
		c = clone(o)
		tag = etagOf(k.meta(o))
		if k.decorate != nil {
			k.decorate(&c)
		}
	}
	var ex any
	if o != nil && k.expand != nil && r.URL.Query().Get("expanded") == "true" {
		ex = k.expand(&c)
	}
	k.s.mu.Unlock()
	if o == nil {
		k.s.respond(w, reply{err: notFound(k.action, name)})
		return
	}
	if ex != nil {
		k.s.respond(w, reply{status: 200, meta: ex, hdr: map[string]string{"ETag": tag}})
		return
	}
	k.s.respond(w, reply{status: 200, meta: c, hdr: map[string]string{"ETag": tag}})
}

func notFound(what, name string) *api.Error {
	return api.Errorf(api.CodeNotFound, "%s %q not found", what, name)
}

func decode[T any](r *http.Request) (*T, *api.Error) {
	var v T
	if e := decodeInto(r, &v, false); e != nil {
		return nil, e
	}
	return &v, nil
}

// decodeNumbers decodes JSON with every number kept as its text (json.Number).
func decodeNumbers(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}

// decodeInto reads a request body as the daemon does: strictly (api.CheckStrict refuses an unknown member, a member that
// appears twice and anything after the value), then into v. An empty body is no error when optional is set.
func decodeInto(r *http.Request, v any, optional bool) *api.Error {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return api.Errorf(api.CodeInvalid, "invalid request body: %v", err)
	}
	if optional && len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := api.CheckStrict(data, v); err != nil {
		return api.Errorf(api.CodeInvalid, "invalid request body: %v", err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return api.Errorf(api.CodeInvalid, "invalid request body: %v", err)
	}
	return nil
}

// insert stores obj, filling identity. s.mu is held.
func (k *kind[T]) insert(obj *T, quiet bool) {
	m := k.meta(obj)
	now := k.s.now()
	if m.UUID == "" {
		m.UUID = newUUID()
	}
	m.Scope = k.scope
	if k.scope == api.ScopeHost {
		m.Host = k.s.uuid
	}
	if m.Generation == 0 {
		m.Generation = 1
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	m.UpdatedAt = now
	k.items[k.keyIn(m.Project, m.Name)] = obj
	if !quiet {
		k.s.emitIn(k.proj(obj), k.action+"-created", k.base+"/"+m.Name)
	}
}

func (k *kind[T]) create(w http.ResponseWriter, r *http.Request) {
	obj, e := decode[T](r)
	if e != nil {
		k.s.respond(w, reply{err: e})
		return
	}
	k.s.respond(w, k.doCreate(r, obj))
}

func (k *kind[T]) doCreate(r *http.Request, obj *T) reply {
	s := k.s
	rc := s.info(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	m := k.meta(obj)
	name := m.Name
	if !validName(name) {
		return reply{err: api.Errorf(api.CodeInvalid, "invalid name %q", name).WithHint("lower case letters, digits and hyphens, starting with a letter, at most 63 characters")}
	}
	if e := checkObject(m, obj); e != nil {
		return reply{err: e}
	}
	if k.scoped {
		if m.Project != "" && m.Project != rc.project {
			return reply{err: api.Errorf(api.CodeInvalid, "metadata.project %q does not match the request's project %q", m.Project, rc.project)}
		}
		m.Project = rc.project
	}
	if k.guard != nil {
		if e := k.guard(rc, obj, "create"); e != nil {
			return reply{err: e}
		}
	}
	if k.items[k.keyIn(m.Project, name)] != nil {
		return reply{err: api.Errorf(api.CodeAlreadyExists, "%s %q already exists", k.action, name)}
	}
	if k.validate != nil {
		if e := k.validate(obj, nil); e != nil {
			return reply{err: e}
		}
	}
	store := func() (any, *api.Error) {
		if k.items[k.keyIn(m.Project, name)] != nil {
			return nil, api.Errorf(api.CodeAlreadyExists, "%s %q already exists", k.action, name)
		}
		if k.assign != nil {
			if e := k.assign(obj, nil); e != nil {
				return nil, e
			}
		}
		k.insert(obj, false)
		if k.after != nil {
			k.after(obj)
		}
		c := clone(obj)
		if k.decorate != nil {
			k.decorate(&c)
		}
		if k.created != nil {
			k.created(&c)
		}
		return c, nil
	}
	if k.asyncCreate {
		op := s.startOp(k.proj(obj), k.plural+".create", "Creating "+k.action+" "+name, map[string][]string{k.plural: {k.base + "/" + name}}, store)
		return reply{op: &op}
	}
	res, e := store()
	if e != nil {
		return reply{err: e}
	}
	return reply{status: 201, meta: res, hdr: map[string]string{"Location": k.base + "/" + name, "ETag": etagOf(k.meta(obj))}}
}

func ifMatchOK(r *http.Request, m *api.ObjectMeta) bool {
	im, err := api.ParseIfMatch(r.Header.Get("If-Match"))
	return err == nil && im.Matches(etagOf(m))
}

func (k *kind[T]) put(w http.ResponseWriter, r *http.Request) {
	obj, e := decode[T](r)
	if e != nil {
		k.s.respond(w, reply{err: e})
		return
	}
	k.s.respond(w, k.replace(r, r.PathValue("name"), func(*T) (*T, *api.Error) { return obj, nil }))
}

func (k *kind[T]) patch(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err == nil {
		err = api.CheckStrict(data, new(T)) // the members of a patch are those of the object, as the daemon checks them
	}
	var patch map[string]any
	if err == nil {
		err = decodeNumbers(data, &patch) // numbers keep their text, as in the daemon: an integer beyond 2^53 stays exact
	}
	if err != nil {
		k.s.respond(w, reply{err: api.Errorf(api.CodeInvalid, "invalid patch: %v", err)})
		return
	}
	k.s.respond(w, k.replace(r, r.PathValue("name"), func(old *T) (*T, *api.Error) {
		var cur map[string]any
		b, _ := json.Marshal(old)
		_ = decodeNumbers(b, &cur)
		b, _ = json.Marshal(mergePatch(cur, patch))
		out := new(T)
		if err := json.Unmarshal(b, out); err != nil {
			return nil, api.Errorf(api.CodeInvalid, "patched object is invalid: %v", err)
		}
		return out, nil
	}))
}

func mergePatch(dst, patch map[string]any) map[string]any {
	for key, v := range patch {
		switch pv := v.(type) {
		case nil:
			delete(dst, key)
		case map[string]any:
			dm, _ := dst[key].(map[string]any)
			if dm == nil {
				dm = map[string]any{}
			}
			dst[key] = mergePatch(dm, pv)
		default:
			dst[key] = v
		}
	}
	return dst
}

func (k *kind[T]) replace(r *http.Request, name string, build func(old *T) (*T, *api.Error)) reply {
	s := k.s
	rc := s.info(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	key, old := k.find(r, name)
	if old == nil {
		return reply{err: notFound(k.action, name)}
	}
	om := k.meta(old)
	name = om.Name
	if !ifMatchOK(r, om) {
		return reply{err: api.Errorf(api.CodePreconditionFailed, "%s %q changed: current generation is %d", k.action, name, om.Generation).
			WithHint("read it again and re-apply your change")}
	}
	obj, e := build(old)
	if e != nil {
		return reply{err: e}
	}
	m := k.meta(obj)
	if m.Name == "" {
		m.Name = name
	}
	if m.Name != name {
		return reply{err: api.Errorf(api.CodeInvalid, "renaming is not supported")}
	}
	if k.scoped && m.Project != "" && m.Project != om.Project {
		return reply{err: api.Errorf(api.CodeInvalid, "metadata.project cannot change")}
	}
	if e := checkObject(m, obj); e != nil {
		return reply{err: e}
	}
	m.UUID, m.Host, m.Scope, m.CreatedAt, m.Project = om.UUID, om.Host, om.Scope, om.CreatedAt, om.Project
	if k.guard != nil {
		if e := k.guard(rc, old, "update"); e != nil {
			return reply{err: e}
		}
		if e := k.guard(rc, obj, "update"); e != nil {
			return reply{err: e}
		}
	}
	if k.keep != nil {
		k.keep(obj, old)
	}
	if k.validate != nil {
		if e := k.validate(obj, old); e != nil {
			return reply{err: e}
		}
	}
	if k.assign != nil {
		if e := k.assign(obj, old); e != nil {
			return reply{err: e}
		}
	}
	m.Generation, m.UpdatedAt = om.Generation, om.UpdatedAt
	a, _ := json.Marshal(obj)
	b, _ := json.Marshal(old)
	if string(a) != string(b) {
		m.Generation = om.Generation + 1
		m.UpdatedAt = s.now()
		k.items[key] = obj
		s.emitIn(k.proj(obj), k.action+"-updated", k.base+"/"+name)
		if k.after != nil {
			k.after(obj)
		}
	} else {
		obj = old
	}
	c := clone(obj)
	if k.decorate != nil {
		k.decorate(&c)
	}
	return reply{status: 200, meta: c, hdr: map[string]string{"ETag": etagOf(k.meta(obj))}}
}

func (k *kind[T]) del(w http.ResponseWriter, r *http.Request) {
	s := k.s
	name := r.PathValue("name")
	rc := s.info(r)
	s.mu.Lock()
	rp := func() reply {
		key, o := k.find(r, name)
		if o == nil {
			return reply{err: notFound(k.action, name)}
		}
		name = k.meta(o).Name
		if m := k.meta(o); !ifMatchOK(r, m) {
			return reply{err: api.Errorf(api.CodePreconditionFailed, "%s %q changed: current generation is %d", k.action, name, m.Generation).
				WithHint("read it again and repeat the delete")}
		}
		if k.guard != nil {
			if e := k.guard(rc, o, "delete"); e != nil {
				return reply{err: e}
			}
		}
		if k.beforeDelete != nil {
			if e := k.beforeDelete(o); e != nil {
				return reply{err: e}
			}
		}
		remove := func() (any, *api.Error) {
			if k.items[key] == nil {
				return nil, notFound(k.action, name)
			}
			if k.onDelete != nil {
				k.onDelete(k.items[key])
			}
			delete(k.items, key)
			s.emitIn(k.proj(o), k.action+"-deleted", k.base+"/"+name)
			return nil, nil
		}
		if k.asyncDelete || k.readonly {
			op := s.startOp(k.proj(o), k.plural+".delete", "Deleting "+k.action+" "+name, map[string][]string{k.plural: {k.base + "/" + name}}, remove)
			return reply{op: &op}
		}
		if _, e := remove(); e != nil {
			return reply{err: e}
		}
		return reply{status: 200, meta: struct{}{}}
	}()
	s.mu.Unlock()
	s.respond(w, rp)
}

func projectOr(p string) string { return p }
