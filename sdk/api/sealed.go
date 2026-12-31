package api

import "strings"

// A sealed value is a jail env value that only the host can read: "sealed:age:" and an age file (base64), encrypted to the
// age recipient the host publishes (ServerInfo.SecretsRecipient, extension sealed_secrets_project). The plaintext starts
// with a line that names the project the value is for, and the host opens the value only for a jail of that project: a
// ciphertext copied into a jail of another project does not open. A value for a host profile names HostProfileProject
// and opens in a jail of any project that uses the profile.

// SealedPrefix starts a sealed env value.
const SealedPrefix = "sealed:age:"

// sealedProjectLine starts the first line of the plaintext of a sealed value.
const sealedProjectLine = "jailops-project: "

// SealedPlaintext is the plaintext to encrypt for a value meant for the jails of project.
func SealedPlaintext(project, value string) []byte {
	return []byte(sealedProjectLine + project + "\n" + value)
}

// ParseSealedPlaintext splits an opened sealed value into the project it names and the value. ok is false when the
// plaintext names no project.
func ParseSealedPlaintext(b []byte) (project, value string, ok bool) {
	rest, found := strings.CutPrefix(string(b), sealedProjectLine)
	if !found {
		return "", "", false
	}
	project, value, found = strings.Cut(rest, "\n")
	if !found || project == "" {
		return "", "", false
	}
	return project, value, true
}
