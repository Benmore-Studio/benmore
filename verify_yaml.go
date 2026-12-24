package main

// The hosted browser runner and offline checks decode the same file format.
// Decoding an upload declaration never opens the file it names.
import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
)

type VerifyRequirement struct {
	Tests    []string `yaml:"tests" json:"tests,omitempty"`
	Journeys []string `yaml:"journeys" json:"journeys,omitempty"`
}

type VerifyContract struct {
	Users        map[string]string            `yaml:"users" json:"users,omitempty"`
	Requirements map[string]VerifyRequirement `yaml:"requirements" json:"requirements,omitempty"`
}

type VerifyViewport struct {
	Width  int `yaml:"width" json:"width"`
	Height int `yaml:"height" json:"height"`
}

// VerifyAction is one entry of a journey's `actions`, sent to the browser
// tools as written. Text and Value are pointers because an empty string is a
// value the tools act on (`fill` with "" clears a field, `select` with ""
// chooses the option whose value is empty) and require as a string: a key the
// journey wrote must be sent, and one it left out must not be.
type VerifyAction struct {
	Do       string  `yaml:"do" json:"do"`
	Selector string  `yaml:"selector,omitempty" json:"selector,omitempty"`
	Text     *string `yaml:"text,omitempty" json:"text,omitempty"`
	// Value is the option value of a `select` action.
	Value *string `yaml:"value,omitempty" json:"value,omitempty"`
	Key   string  `yaml:"key,omitempty" json:"key,omitempty"`
	MS    int     `yaml:"ms,omitempty" json:"ms,omitempty"`
	Y     int     `yaml:"y,omitempty" json:"y,omitempty"`
	// File is the file of an `upload` action.
	File *VerifyUploadFile `yaml:"file,omitempty" json:"file,omitempty"`
	// Dialog answers a confirm(), alert() or prompt() the action opens.
	Dialog string `yaml:"dialog,omitempty" json:"dialog,omitempty"`
}

type VerifyTextAssertion struct {
	Selector string `yaml:"selector" json:"selector"`
	Contains string `yaml:"contains,omitempty" json:"contains,omitempty"`
	Equals   string `yaml:"equals,omitempty" json:"equals,omitempty"`
}

type VerifyCountAssertion struct {
	Selector string `yaml:"selector" json:"selector"`
	Equals   int    `yaml:"equals" json:"equals"`
}

type VerifyURLAssertion struct {
	Contains string `yaml:"contains,omitempty" json:"contains,omitempty"`
	Equals   string `yaml:"equals,omitempty" json:"equals,omitempty"`
}

type VerifyAssertion struct {
	Visible            string                `yaml:"visible,omitempty" json:"visible,omitempty"`
	Text               *VerifyTextAssertion  `yaml:"text,omitempty" json:"text,omitempty"`
	Count              *VerifyCountAssertion `yaml:"count,omitempty" json:"count,omitempty"`
	URL                *VerifyURLAssertion   `yaml:"url,omitempty" json:"url,omitempty"`
	HorizontalOverflow *bool                 `yaml:"horizontal_overflow,omitempty" json:"horizontal_overflow,omitempty"`
}

type VerifyExpectedFailedRequest struct {
	Method string `yaml:"method" json:"method"`
	Path   string `yaml:"path" json:"path"`
	Status int    `yaml:"status" json:"status"`
}

type VerifyJourney struct {
	Name                   string                        `yaml:"name" json:"name"`
	Tags                   []string                      `yaml:"tags" json:"tags,omitempty"`
	User                   string                        `yaml:"user,omitempty" json:"user,omitempty"`
	Path                   string                        `yaml:"path" json:"path"`
	Viewport               VerifyViewport                `yaml:"viewport,omitempty" json:"viewport"`
	Viewports              []VerifyViewport              `yaml:"viewports,omitempty" json:"viewports,omitempty"`
	Screenshot             bool                          `yaml:"screenshot,omitempty" json:"screenshot,omitempty"`
	Wait                   int                           `yaml:"wait,omitempty" json:"wait,omitempty"`
	Actions                []VerifyAction                `yaml:"actions,omitempty" json:"actions,omitempty"`
	SequentialActions      bool                          `yaml:"sequential_actions,omitempty" json:"sequential_actions,omitempty"`
	ScriptFile             string                        `yaml:"script_file,omitempty" json:"script_file,omitempty"`
	Assertions             []VerifyAssertion             `yaml:"assertions" json:"assertions"`
	ExpectedFailedRequests []VerifyExpectedFailedRequest `yaml:"expected_failed_requests,omitempty" json:"expected_failed_requests,omitempty"`
	Source                 string                        `yaml:"-" json:"source"`
	// Script is the text of ScriptFile, read when the journeys are loaded to
	// be run.
	Script string `yaml:"-" json:"-"`
}

// How a browser action answers a JavaScript dialog; "" leaves it to the
// browser tools' default.
const (
	browserDialogAccept  = "accept"
	browserDialogDismiss = "dismiss"
)

func browserDialogAnswerValid(answer string) bool {
	return answer == "" || answer == browserDialogAccept || answer == browserDialogDismiss
}

// journeyUploadTakes says what the action takes in a journey file.
const journeyUploadTakes = "an `upload` action takes `selector` (a file input) and `file`: {name, type (optional), and one of text, content_b64 or path (a file in the app workspace)}"

// VerifyUploadFile is the `file` of an upload action. Text and ContentB64 are
// pointers because an empty file is a file: `text: ""` uploads zero bytes.
type VerifyUploadFile struct {
	Name       string  `json:"name"`
	Type       string  `json:"type,omitempty"`
	Text       *string `json:"text,omitempty"`
	ContentB64 *string `json:"content_b64,omitempty"`
	// Path is replaced by ContentB64 when the journey is loaded and is never
	// sent.
	Path string `json:"-"`
}

// UnmarshalYAML reads the mapping itself so that an unknown key is refused
// with what the action takes instead of the decoder's "field not found".
func (f *VerifyUploadFile) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: `file` must be a mapping; %s", n.Line, journeyUploadTakes)
	}
	*f = VerifyUploadFile{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		switch key.Value {
		case "name", "type", "text", "content_b64", "path":
		default:
			return fmt.Errorf("line %d: unknown key %q in `file`; %s", key.Line, key.Value, journeyUploadTakes)
		}
		if value.Kind != yaml.ScalarNode || value.Tag == "!!null" {
			return fmt.Errorf("line %d: `file.%s` must be a string", value.Line, key.Value)
		}
		text := value.Value
		switch key.Value {
		case "name":
			f.Name = text
		case "type":
			f.Type = text
		case "text":
			f.Text = &text
		case "content_b64":
			f.ContentB64 = &text
		case "path":
			f.Path = text
		}
	}
	return nil
}

// Keep the line and misspelled field, and name the part of the file to fix.
var verifyDecodeWords = strings.NewReplacer(
	"yaml: unmarshal errors:\n", "",
	"not found in type main.VerifyAssertion", "not found in a journey assertion (use visible, text, count, url or horizontal_overflow)",
	"not found in type main.VerifyJourney", "not found in a journey",
	"not found in type main.VerifyAction", "not found in a journey action",
	"not found in type main.VerifyContract", "not found in verify.yaml",
	"not found in type main.VerifyRequirement", "not found in a requirement",
	"not found in type main.VerifyViewport", "not found in viewport",
	"not found in type main.VerifyExpectedFailedRequest", "not found in expected_failed_requests",
	"not found in type main.VerifyCountAssertion", "not found in a count assertion",
	"not found in type main.VerifyTextAssertion", "not found in a text assertion",
	"not found in type main.VerifyURLAssertion", "not found in a URL assertion",
)

func decodeVerifyYAML(data []byte, dst any) error {
	if err := checkYAMLShape(data); err != nil {
		return err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(dst); err != nil {
		if _, ok := err.(*yaml.TypeError); ok {
			return errors.New(strings.TrimSpace(verifyDecodeWords.Replace(err.Error())))
		}
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple YAML documents are not supported")
		}
		return err
	}
	return nil
}

// Both loaders assign the file stem when a journey omits its name.
func (j *VerifyJourney) defaultName(file string) {
	if strings.TrimSpace(j.Name) == "" {
		j.Name = strings.TrimSuffix(strings.TrimSuffix(file, ".yaml"), ".yml")
	}
}

func (j VerifyJourney) checkContract(c VerifyContract) error {
	if j.User != "" {
		if _, ok := c.Users[j.User]; !ok {
			return fmt.Errorf("journey %q references unknown named user %q", j.Name, j.User)
		}
	}
	if len(j.Assertions) == 0 {
		return fmt.Errorf("journey %q has zero assertions", j.Name)
	}
	for i, action := range j.Actions {
		if !browserDialogAnswerValid(action.Dialog) {
			return fmt.Errorf("journey %q action %d: `dialog` is accept or dismiss, not %q", j.Name, i+1, action.Dialog)
		}
	}
	return j.checkViewports()
}

// checkViewports checks a `viewports` list: whole sizes, each of them once,
// and no `viewport` beside it. The loader fills in a missing Viewport after
// this, so a size here is one the file wrote.
func (j VerifyJourney) checkViewports() error {
	if len(j.Viewports) == 0 {
		return nil
	}
	if j.Viewport != (VerifyViewport{}) {
		return fmt.Errorf("journey %q has both `viewport` and `viewports`; keep one", j.Name)
	}
	seen := map[VerifyViewport]bool{}
	for _, v := range j.Viewports {
		if v.Width <= 0 || v.Height <= 0 {
			return fmt.Errorf("journey %q: each of `viewports` needs a width and a height", j.Name)
		}
		if seen[v] {
			return fmt.Errorf("journey %q lists the viewport %dx%d twice", j.Name, v.Width, v.Height)
		}
		seen[v] = true
	}
	return nil
}

// runs is the journey once per size it names; each run carries the size in
// its name.
func (j VerifyJourney) runs() []VerifyJourney {
	if len(j.Viewports) == 0 {
		return []VerifyJourney{j}
	}
	out := make([]VerifyJourney, 0, len(j.Viewports))
	for _, v := range j.Viewports {
		run := j
		run.Name = fmt.Sprintf("%s [%dx%d]", j.Name, v.Width, v.Height)
		run.Viewport, run.Viewports = v, nil
		out = append(out, run)
	}
	return out
}
