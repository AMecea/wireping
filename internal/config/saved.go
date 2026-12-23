package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Saved stands for a secret in an exported file. It means the value that the
// nodes already have.
const Saved = "${saved:}"

const revisionKey = "revision"

// hiddenFields calls f with every value that is left out of an exported file:
// where it is, and the mapping and field that hold it.
func hiddenFields(top *yaml.Node, f func(place string, m *yaml.Node, name string)) {
	destinations := func(place string, m *yaml.Node) {
		list := field(m, "destinations")
		if list == nil {
			return
		}
		for _, d := range list.Content {
			if name := field(d, "name"); name != nil {
				f(place+" destination "+name.Value, d, "url")
				f(place+" destination "+name.Value, d, "routing_key")
				f(place+" destination "+name.Value, d, "bot_token")
			}
		}
	}
	destinations("platform", field(top, "platform"))
	orgs := field(top, "organizations")
	if orgs == nil {
		return
	}
	for _, o := range orgs.Content {
		id := field(o, "id")
		if id == nil {
			continue
		}
		place := "organization " + id.Value
		destinations(place, o)
		if secrets := field(o, "secrets"); secrets != nil && secrets.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(secrets.Content); i += 2 {
				name := secrets.Content[i].Value
				f(place+" secret "+name, secrets, name)
			}
		}
		if checks := field(o, "checks"); checks != nil {
			for _, c := range checks.Content {
				hiddenInCheck(place, c, f)
			}
		}
	}
}

// hiddenInCheck finds what the dashboard does not show either. A value that uses
// ${secret:...} tells nothing.
func hiddenInCheck(place string, c *yaml.Node, f func(string, *yaml.Node, string)) {
	name := ""
	if id := field(c, "id"); id != nil {
		name = id.Value
	} else if n := field(c, "name"); n != nil {
		name = slug(n.Value)
	}
	place += " check " + name
	hide := func(m *yaml.Node, name string) {
		n := field(m, name)
		if n == nil {
			return
		}
		if b, _ := yaml.Marshal(n); !strings.Contains(string(b), "${secret:") {
			f(place, m, name)
		}
	}
	hide(c, "send")
	hide(c, "send_hex")
	r := field(c, "request")
	if r == nil {
		return
	}
	for _, name := range []string{"body", "bearer_token", "client_certificate"} {
		hide(r, name)
	}
	hide(field(r, "basic_auth"), "username")
	hide(field(r, "basic_auth"), "password")
	if headers := field(r, "headers"); headers != nil && headers.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(headers.Content); i += 2 {
			if name := headers.Content[i].Value; !harmless(name) {
				hide(headers, name)
			}
		}
	}
}

// Export writes a configuration to a file that people can edit and keep: without
// secrets, and with a number that tells which changes it includes.
func Export(current []byte, revision uint64) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(current, &doc); err != nil || doc.Kind == 0 {
		return nil, errors.Join(errors.New("there is no configuration yet"), err)
	}
	plain(&doc)
	top := doc.Content[0]
	hiddenFields(top, func(_ string, m *yaml.Node, name string) {
		if field(m, name) != nil {
			set(m, name, Saved)
		}
	})
	number := &yaml.Node{}
	number.Encode(revision)
	top.Content = append([]*yaml.Node{scalarNode(revisionKey), number}, top.Content...)
	return yaml.Marshal(&doc)
}

// Fill puts the values that the nodes have in place of ${saved:}, and returns
// the revision that the file was exported from, or 0. If current is nil, any
// value will do, because the result is only used to look for mistakes.
func Fill(file, current []byte) ([]byte, uint64, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(file, &doc); err != nil || doc.Kind == 0 {
		return file, 0, err
	}
	top := doc.Content[0]
	var revision uint64
	changed := false
	if n := field(top, revisionKey); n != nil {
		var err error
		if revision, err = strconv.ParseUint(n.Value, 10, 64); err != nil {
			return nil, 0, errors.New("revision must be the number from wireping config")
		}
		set(top, revisionKey, "")
		changed = true
	}
	have := map[string]*yaml.Node{}
	if current != nil {
		var now yaml.Node
		if err := yaml.Unmarshal(current, &now); err == nil && now.Kind != 0 {
			plain(&now)
			hiddenFields(now.Content[0], func(place string, m *yaml.Node, name string) { have[place+" "+name] = field(m, name) })
		}
	}
	var errs []error
	hiddenFields(top, func(place string, m *yaml.Node, name string) {
		n := field(m, name)
		if n == nil || n.Value != Saved {
			return
		}
		changed = true
		value := have[place+" "+name]
		switch {
		case current == nil && name == "client_certificate":
			set(m, name, "")
		case current == nil && name == "send_hex":
			set(m, name, "00")
		case current == nil && name == "bot_token":
			set(m, name, "0:saved")
		case current == nil:
			set(m, name, "https://hooks.slack.com/")
		case value == nil:
			errs = append(errs, fmt.Errorf("line %d: there is no saved value for %s", n.Line, place))
		default:
			set(m, name, value)
		}
	})
	if err := errors.Join(errs...); err != nil || !changed {
		return file, revision, err
	}
	out, err := yaml.Marshal(&doc)
	return out, revision, err
}
