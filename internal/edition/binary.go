package edition

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"unicode"
)

// ReadBinary reads edition metadata without executing the candidate. Missing or
// unreadable Go metadata is an error; it must never imply the standard edition.
func ReadBinary(path string) (string, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("не удалось прочитать сведения Go о сборке: %w", err)
	}
	id, err := ParseBuildInfo(info)
	if err != nil || id == "events" || ExplicitStandard(info) {
		return id, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return UntaggedEdition(data), nil
}

func ExplicitStandard(info *debug.BuildInfo) bool {
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			for _, tag := range strings.FieldsFunc(s.Value, tagSeparator) {
				if tag == "standard" {
					return true
				}
			}
		}
	}
	return false
}
func tagSeparator(r rune) bool { return r == ',' || unicode.IsSpace(r) }

// UntaggedEdition is called only after validating the Go build information.
// Explicitly tagged packages keep their original compiler-recorded identity.
func UntaggedEdition(data []byte) string {
	if bytes.Contains(data, []byte("Rasadix SIEM [rasadix-edition:events:v1]")) {
		return "events"
	}
	return "standard"
}

// ParseBuildInfo derives the edition from the compiler-recorded build tags.
// Old standard Go builds without -tags remain recognizable as standard.
func ParseBuildInfo(info *debug.BuildInfo) (string, error) {
	if info == nil || !strings.HasPrefix(info.GoVersion, "go") {
		return "", errors.New("в сборке отсутствуют корректные сведения Go")
	}
	tags, found := "", false
	for _, setting := range info.Settings {
		if setting.Key != "-tags" {
			continue
		}
		if found {
			return "", errors.New("в сборке неоднозначно указаны теги Go")
		}
		tags, found = setting.Value, true
	}
	for _, tag := range strings.FieldsFunc(tags, tagSeparator) {
		if tag == "securityevents" {
			if ExplicitStandard(info) {
				return "", errors.New("противоречивые теги редакции")
			}
			return "events", nil
		}
	}
	return "standard", nil
}
