package jsonshape

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLines(t *testing.T) {
	var v any
	d := json.NewDecoder(strings.NewReader(`{"a":{"b":1,"c":["x"],"d":null},"e":true,"f":[{"g":"<volatile>"},{"g":"<volatile>","h":2}],"i":{}}`))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(Lines(v), "\n")
	want := strings.Join([]string{
		". object", ".a object", ".a.b number", ".a.c array", ".a.c[] string", ".a.d null", ".e bool",
		".f array", ".f[] object", ".f[].g any", ".f[].h number", ".i object",
	}, "\n")
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
