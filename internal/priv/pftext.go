package priv

import (
	"strings"
)

// pfReaders are the words of pf.conf that make pfctl open a path the ruleset names: a table read from a file (file),
// another file read in (include), an anchor loaded from a file (load anchor ... from), the OS fingerprints file (set
// fingerprints). pfctl runs as root, so each of them would read any file of the host, and pfctl's answer carries what it
// found there. No ruleset the helper hands to pfctl holds one of them, whatever the admin assertion: what a ruleset
// needs is in its own text.
var pfReaders = map[string]bool{"file": true, "include": true, "load": true, "fingerprints": true}

// checkPFWords reads a ruleset the way pfctl's lexer does (parse.y, yylex and lgetc) and refuses a word of pfReaders,
// a macro ($name, whose value pfctl reads again as words) and every control character but tab and newline, DEL
// included; without rawAdmin, it also refuses a statement that starts with set (a global option of pf). The reading
// follows pfctl, not lines: outside a quoted string a backslash and a newline vanish anywhere (fi\<newline>le is
// "file") and a backslash before any other character vanishes; a comment runs to the end of the line, continuations
// included; a quoted string (double or single quotes) is never a keyword and may span lines, and inside it a backslash
// escapes only the quote, a blank or a newline. Words are compared without regard to case. The refusal names the line,
// never its text, which may hold what must not reach the audit log.
func checkPFWords(rs string, rawAdmin bool) error {
	line := 1
	for k := 0; k < len(rs); k++ {
		switch c := rs[k]; {
		case c == '\n':
			line++
		case c < 0x20 && c != '\t' || c == 0x7f:
			// pfctl drops some (START_EXPAND, DONE_EXPAND), reads \r as a token of its own and ends a word at \f and DEL:
			// each could hide where a statement starts or split a word, and none has a place in a ruleset
			return invalid("ruleset line %d holds a control character", line)
		}
	}
	s := pfLexer{src: rs, line: 1}
	first := true // the next word starts a statement
	for {
		c, ok := s.get()
		if !ok {
			return nil
		}
		switch {
		case c == '\n':
			s.line++
			first = true
		case c == ' ' || c == '\t':
		case c == '#':
			for {
				c, ok = s.get()
				if !ok {
					return nil
				}
				if c == '\n' {
					s.line++
					first = true
					break
				}
			}
		case c == '"' || c == '\'':
			if !s.quoted(c) {
				return nil // pfctl fails on a string that does not end
			}
			first = false
		case c == '$':
			return forbidden("ruleset line %d uses a macro: the helper takes a ruleset with its values written out", s.line)
		case isPFWordStart(c):
			at := s.line
			w := []byte{c}
			for {
				c, ok = s.get()
				if !ok {
					break
				}
				if !isPFWordByte(c) {
					s.unget(c)
					break
				}
				w = append(w, c)
			}
			word := strings.ToLower(string(w))
			if pfReaders[word] {
				return forbidden("ruleset line %d: %q makes pfctl read a file; a ruleset carries all it needs in its own text", at, word)
			}
			if first && word == "set" && !rawAdmin {
				return forbidden("ruleset line %d sets a global option of pf, which needs the admin assertion and admin-raw-pf", at)
			}
			first = false
		default:
			first = false
		}
	}
}

// pfLexer is the input of checkPFWords, read as pfctl's lgetc reads it.
type pfLexer struct {
	src  string
	i    int
	back []byte
	line int
}

// get is the next character outside a quoted string: a backslash and a newline are skipped (the line still counts), a
// backslash before another character gives that character, and a backslash at the end gives the end.
func (s *pfLexer) get() (byte, bool) {
	if n := len(s.back); n > 0 {
		c := s.back[n-1]
		s.back = s.back[:n-1]
		return c, true
	}
	for s.i < len(s.src) {
		c := s.src[s.i]
		s.i++
		if c != '\\' {
			return c, true
		}
		if s.i >= len(s.src) {
			return 0, false
		}
		next := s.src[s.i]
		s.i++
		if next != '\n' {
			return next, true
		}
		s.line++
	}
	return 0, false
}

func (s *pfLexer) unget(c byte) { s.back = append(s.back, c) }

// quoted reads a quoted string to its closing quote q and reports whether there was one. Inside it pfctl reads the
// characters as they are; a backslash before q, a blank or a tab gives that character, a backslash and a newline vanish,
// and a backslash before anything else stays (the next character is read again).
func (s *pfLexer) quoted(q byte) bool {
	for s.i < len(s.src) {
		c := s.src[s.i]
		s.i++
		switch c {
		case '\n':
			s.line++
		case '\\':
			if s.i >= len(s.src) {
				return false
			}
			switch s.src[s.i] {
			case q, ' ', '\t':
				s.i++
			case '\n':
				s.i++
				s.line++
			}
		case q:
			return true
		}
	}
	return false
}

func isPFAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// isPFWordStart is what starts a word in pfctl's lexer (a number is a word here: what follows its digits continues it).
func isPFWordStart(c byte) bool { return isPFAlnum(c) || c == ':' || c == '_' }

// isPFWordByte is allowed_in_string of pfctl's lexer: letters, digits and punctuation but ( ) { } < > ! = / # ,
func isPFWordByte(c byte) bool {
	if isPFAlnum(c) {
		return true
	}
	if c <= ' ' || c >= 0x7f {
		return false
	}
	return !strings.ContainsRune("(){}<>!=/#,", rune(c))
}
