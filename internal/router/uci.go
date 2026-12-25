//go:build linux

// Package router runs SplitWire on a Linux router, with OpenWrt's ways of
// configuring one: tunnels for everyone behind it, or for some computers.
package router

import (
	"fmt"
	"strings"
)

// section is a section of an OpenWrt configuration file.
type section struct {
	kind, name string
	options    map[string][]string
}

func (s *section) get(option string) string {
	if v := s.options[option]; len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

// on reads a yes or no; unset gives the default.
func (s *section) on(option string, unset bool) bool {
	switch strings.ToLower(s.get(option)) {
	case "1", "on", "true", "yes", "enabled":
		return true
	case "0", "off", "false", "no", "disabled":
		return false
	}
	return unset
}

// parseUCI reads a configuration file of OpenWrt.
func parseUCI(text string) ([]section, error) {
	var out []section
	for i, line := range strings.Split(text, "\n") {
		words, err := split(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		switch {
		case len(words) == 0 || words[0] == "package":
		case words[0] == "config" && (len(words) == 2 || len(words) == 3):
			s := section{kind: words[1], options: make(map[string][]string)}
			if len(words) == 3 {
				s.name = words[2]
			}
			out = append(out, s)
		case (words[0] == "option" || words[0] == "list") && len(words) == 3 && len(out) > 0:
			o := out[len(out)-1].options
			if words[0] == "option" {
				o[words[1]] = nil
			}
			o[words[1]] = append(o[words[1]], words[2])
		default:
			return nil, fmt.Errorf("line %d: this is not a setting: %s", i+1, strings.TrimSpace(line))
		}
	}
	return out, nil
}

// split cuts a line into words the way a shell does.
func split(line string) ([]string, error) {
	var out []string
	var word strings.Builder
	in := false
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			switch {
			case c == quote:
				quote = 0
			case c == '\\' && quote == '"' && i+1 < len(line):
				i++
				word.WriteByte(line[i])
			default:
				word.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote, in = c, true
		case c == '\\' && i+1 < len(line):
			i++
			word.WriteByte(line[i])
			in = true
		case c == ' ' || c == '\t' || c == '\r':
			if in {
				out = append(out, word.String())
				word.Reset()
				in = false
			}
		case c == '#' && !in:
			return out, nil
		default:
			word.WriteByte(c)
			in = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("a quote is not closed")
	}
	if in {
		out = append(out, word.String())
	}
	return out, nil
}
