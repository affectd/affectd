// Package campaign reads campaign packs, which describe known attacks: the
// traces they leave on a machine and the steps to take. campaigns/README.md
// documents the format, and decision 0020 the reasons for it.
package campaign

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

// Pack describes one attack.
type Pack struct {
	// ID is also the name of the pack's file, without .yaml.
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	// References are the URLs of the pack's sources by the names that traces use.
	References map[string]string `yaml:"references"`
	Traces     []Trace           `yaml:"traces"`
	Response   Response          `yaml:"response"`
}

// Trace is a file or folder that proves the attack on its own.
type Trace struct {
	In Place `yaml:"in"`
	// OS is empty for every system that has the place.
	OS []OS `yaml:"os"`
	// Path is relative to the place, with forward slashes. It ends with one if it
	// is a folder. A * stands for any text within one name.
	Path string `yaml:"path"`
	// SHA256 are hashes in lower-case hex. One has to match.
	SHA256 []string `yaml:"sha256"`
	// Contains are texts that all have to be in the file.
	Contains []string `yaml:"contains"`
	// Change says whether the attack made the file, or only changed one that
	// mustn't simply be deleted.
	Change Change `yaml:"change"`
	// Persistence means that it starts the attack again.
	Persistence bool `yaml:"persistence"`
	// Sources are names of the pack's References.
	Sources []string `yaml:"sources"`
}

// Place is where a trace's path starts.
type Place string

// The places are documented in campaigns/README.md.
const (
	Home         Place = "home"
	Project      Place = "project"
	NodeModules  Place = "node_modules"
	SitePackages Place = "site-packages"
	Extensions   Place = "extensions"
	Temp         Place = "temp"
	Library      Place = "library"
	AppData      Place = "appdata"
	LocalAppData Place = "localappdata"
	ProgramData  Place = "programdata"
)

// OS is an operating system.
type OS string

// The systems that affectd runs on.
const (
	MacOS   OS = "macos"
	Linux   OS = "linux"
	Windows OS = "windows"
)

// Change is what an attack did to a file.
type Change string

// The changes. There is no default, because taking an edited file for a created
// one would tell users to delete a file of their own.
const (
	Created Change = "created"
	Edited  Change = "edited"
)

// Response holds the steps to take, in the order of the fields. The order
// matters: some attacks wipe the home folder when a stolen token is revoked, so
// what keeps them running has to go first.
type Response struct {
	RemovePersistence []string `yaml:"remove_persistence"`
	RevokeCredentials []string `yaml:"revoke_credentials"`
	LookForAbuse      []string `yaml:"look_for_abuse"`
	CleanUp           []string `yaml:"clean_up"`
	Verify            []string `yaml:"verify"`
}

// maxSize is the size limit of a message in the threat data (decision 0015),
// which packs are going to be part of. Whoever encodes a pack still has to check
// the size of the message.
const maxSize = 64 << 10

// Parse reads the pack in file and checks it. name is the file's name, without
// folders. The error names what is wrong, with the pack's own text quoted.
func Parse(name string, file []byte) (*Pack, error) {
	p, err := parse(name, file)
	if err != nil {
		return nil, fmt.Errorf("campaign: %w", err)
	}
	return p, nil
}

func parse(name string, file []byte) (*Pack, error) {
	if len(file) > maxSize {
		return nil, fmt.Errorf("the file has %d bytes, and the limit is %d", len(file), maxSize)
	}
	if err := checkVisible(file); err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(file))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("not a YAML file: %+q", err.Error())
	}
	if err := dec.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file has more after the pack")
	}
	if err := checkNode(&doc); err != nil {
		return nil, err
	}
	// A node can't be decoded strictly, so this reads the file again.
	dec = yaml.NewDecoder(bytes.NewReader(file))
	dec.KnownFields(true) // a misspelt condition would otherwise match more files
	var p Pack
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("not a pack: %+q", err.Error())
	}
	if err := p.check(name); err != nil {
		return nil, err
	}
	return &p, nil
}
