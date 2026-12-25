package render

import (
	"fmt"
	"path"
	"strings"

	"jailops.net/jailops/sdk/api"
)

// The bash prompt of a FreeBSD jail (docs/shell.md): two files JailOps owns, api.EnvFile (the variables that say where
// the jail is, EnvScript) and api.PromptFile, and a marked block at the top of the two system start-up files of the
// FreeBSD bash package that sources them.

// EnvScript is the text of api.EnvFile. It is the same in every jail: the host starts a jail with the parameters
// env.jailops_jail, env.jailops_project and env.jailops_host (JailConf), which the jail reads as the lines key=value
// of the read-only sysctl security.jail.env, and the script exports them as JAILOPS_JAIL, JAILOPS_PROJECT and
// JAILOPS_HOST in the shell that sources it. Any tool may write that buffer, so only a line whose key is one of the
// three names is used, and only when its
// value is made of lower-case letters, digits and hyphens (the letters are spelled out, so no locale widens the
// range): nothing a value holds can be run or end an assignment. The three variables (and the tag of the prompt) are
// unset first, so a value the shell inherited never stays when the sysctl does not carry the key. It is POSIX sh and
// runs one sysctl when a shell starts.
func EnvScript() string {
	return `# Managed by JailOps: where this jail is. The same text in every jail (jailops jail shell-setup JAIL writes it).
# The host starts the jail with the parameters env.jailops_jail, env.jailops_project and env.jailops_host; here they
# are lines key=value of the sysctl security.jail.env (sysctl -n security.jail.env), and this file exports those three.
unset JAILOPS_JAIL JAILOPS_PROJECT JAILOPS_HOST _jailops_tag
while IFS='=' read -r _jailops_k _jailops_v; do
	case "$_jailops_v" in '' | *[!abcdefghijklmnopqrstuvwxyz0123456789-]*) continue ;; esac
	case "$_jailops_k" in
	jailops_jail) JAILOPS_JAIL=$_jailops_v; export JAILOPS_JAIL ;;
	jailops_project) JAILOPS_PROJECT=$_jailops_v; export JAILOPS_PROJECT ;;
	jailops_host) JAILOPS_HOST=$_jailops_v; export JAILOPS_HOST ;;
	esac
done <<JAILOPS_ENV
$(sysctl -n security.jail.env 2>/dev/null)
JAILOPS_ENV
unset _jailops_k _jailops_v
`
}

// PromptFile renders api.PromptFile for the PS1 text ps1 (api.EffectivePS1). The text must pass api.CheckPS1: it
// is written as a single-quoted assignment, and the check guarantees that it holds only the references to the
// three variables of EnvScript, the tag of the default prompt and text api.CheckPrompt accepts: no single quote,
// no line break and nothing bash would run when it expands the prompt. The assignment is made only in an
// interactive bash, so sh, scripts and `bash -c` are not affected.
func PromptFile(ps1 string) (string, error) {
	if ps1 == api.PromptDefault || ps1 == api.PromptShort || ps1 == api.PromptNone {
		return "", fmt.Errorf("render: %q is a prompt value, not a PS1 text", ps1)
	}
	if err := api.CheckPS1(ps1); err != nil {
		return "", fmt.Errorf("render: %w", err)
	}
	// belt and braces: CheckPS1 refuses all of these
	if strings.ContainsAny(ps1, "'\n\r\x00`") {
		return "", fmt.Errorf("render: the prompt holds a quote or a line break")
	}
	var b strings.Builder
	b.WriteString("# Managed by JailOps: the prompt of this jail. JailOps rewrites this file;\n")
	b.WriteString("# change the prompt with: jailops config set JAIL prompt default|short|none|PS1\n")
	b.WriteString("# In bash your own ~/.bashrc or ~/.bash_profile is read after this file and wins; in sh this file is read at\n")
	b.WriteString("# the end of ~/.shrc, after ~/.profile: set a PS1 of your own below the JailOps block of ~/.shrc.\n")
	b.WriteString("# Only an interactive shell (sh or bash) sets the prompt; scripts, sh -c and bash -c are not affected.\n")
	b.WriteString("case \"$-\" in\n*i*)\n")
	for _, l := range api.VarCheckLines() {
		b.WriteString("\t" + l + "\n")
	}
	if api.PromptUsesWhere(ps1) {
		b.WriteString("\t" + api.WhereLine() + "\n")
		for _, l := range api.TagLines() {
			b.WriteString("\t" + l + "\n")
		}
	}
	b.WriteString("\tPS1='" + bakePS1(ps1) + "'\n")
	b.WriteString("\t;;\nesac\n")
	return b.String(), nil
}

// bakePS1 turns the references of a PS1 text (the variables of EnvFile and the tag) into values taken when the prompt file
// is read: '..'"${_jailops_tag}"'..'. FreeBSD's sh on 15.1 expands nothing in PS1 when it shows the prompt (a reference
// stays as the text ${name}; the 16.0 test VM expands a plain ${name} only), bash expands everything, so the one way
// that works in both is to put the values in the text at once. The text then holds nothing the shell could run later
// because a value is only a word of lower-case letters, digits and hyphens (api.VarCheckLines, which the prompt file
// runs first, makes any other inherited value empty, and EnvScript unsets the variables before it reads them) or the tag
// the prompt file built itself from such words and fixed text: no backslash, no quote, no dollar sign.
func bakePS1(ps1 string) string {
	for _, ref := range append(api.PromptRefs(), api.TagRef()) {
		ps1 = strings.ReplaceAll(ps1, ref, `'"`+ref+`"'`)
	}
	return ps1
}

// The marked block at the top of the two start-up files of bash (api.ProfilePath, read by a login bash, and api.BashrcPath,
// read by every other interactive bash): it sources every file of /usr/local/etc/profile.d, JailOps' own (api.EnvFile and
// api.PromptFile) and the ones an administrator or a recipe puts there. FreeBSD's /etc/profile reads that directory for a
// login sh itself and starts a login bash's file after the variable _loaded was set; the block does the reading only
// where nobody did it, so no file is sourced twice.
const (
	promptBegin = "# BEGIN jailops shell: managed by JailOps (jailops jail shell-setup writes it)"
	promptEnd   = "# END jailops shell"
)

func promptBlock() string {
	return promptBegin + "\n" +
		"if [ -z \"${_loaded:-}\" ]; then\n" +
		"\tfor _jailops_f in " + path.Dir(api.EnvFile) + "/*.sh; do\n" +
		"\t\tif [ -r \"$_jailops_f\" ]; then . \"$_jailops_f\"; fi\n" +
		"\tdone\n" +
		"\tunset _jailops_f\n" +
		"fi\n" + promptEnd + "\n"
}

// splitPromptBlock returns the text of existing before and after the marked block, and whether there was one. A begin
// line without an end line is an error: the file was edited by hand and is left alone.
func splitPromptBlock(existing string) (before, after string, found bool, err error) {
	var b, a strings.Builder
	in := false
	for _, l := range strings.SplitAfter(existing, "\n") {
		t := strings.TrimRight(l, "\n")
		switch {
		case !in && strings.HasPrefix(t, "# BEGIN jailops shell"):
			if found {
				return "", "", false, fmt.Errorf("render: the file has two jailops shell blocks")
			}
			in, found = true, true
		case in && t == promptEnd:
			in = false
		case in:
		case found:
			a.WriteString(l)
		default:
			b.WriteString(l)
		}
	}
	if in {
		return "", "", false, fmt.Errorf("render: the jailops shell block has no end line (%q)", promptEnd)
	}
	return b.String(), a.String(), found, nil
}

// PromptHookSet returns existing (the content of api.ProfilePath or api.BashrcPath, empty when the file does not
// exist) with the marked block at its top, so the file's own lines and the user's start-up files come after it
// and win. A block that is there already is replaced; every other line is kept as it is.
func PromptHookSet(existing string) (string, error) {
	before, after, _, err := splitPromptBlock(existing)
	if err != nil {
		return "", err
	}
	return promptBlock() + before + after, nil
}

// ShrcHookSet returns existing (the content of api.ShrcPath, empty when the file does not exist) with the marked block
// that sources api.PromptFile. A file without the block gets it at its END: FreeBSD's root .shrc sets PS1 itself, and
// the block must come after that line to win. A block that is there already is replaced where it is, because a user's
// own PS1 goes below it (PromptFile says so) and must stay there. Without a prompt the block is removed and nothing
// else changes.
func ShrcHookSet(existing string, withPrompt bool) (string, error) {
	before, after, found, err := splitPromptBlock(existing)
	if err != nil {
		return "", err
	}
	if !withPrompt {
		return before + after, nil
	}
	// a non-login sh (jailops shell, jexec) reads only $ENV, not /etc/profile and so not the directory profile.d: the
	// block sources the file that derives the variables of the jail as well, before the prompt file that uses them
	block := promptBegin + "\n" +
		"if [ -r " + api.EnvFile + " ]; then . " + api.EnvFile + "; fi\n" +
		"if [ -r " + api.PromptFile + " ]; then . " + api.PromptFile + "; fi\n" + promptEnd + "\n"
	if found {
		return before + block + after, nil
	}
	if before != "" && !strings.HasSuffix(before, "\n") {
		before += "\n"
	}
	return before + block, nil
}
