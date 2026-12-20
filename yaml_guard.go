package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

// yaml.v3 decodes a mapping by comparing every key with every later key to
// report duplicates, so decoding cost is quadratic in a mapping's width: a
// file of flat `kN: v` lines can be small enough to pass a size limit and
// still take minutes of one CPU core to decode. YAML is validated on every
// write and deployed configuration is parsed by a process that serves other
// requests, so the cost of a decode has to be bounded before it starts.
// checkYAMLShape measures the decode cost in a linear pass over the document
// tree (which decodes no mappings and expands no aliases) and refuses input
// past a budget no real configuration approaches.
const (
	yamlMaxBytes = 8 << 20
	// Total pairwise key comparisons across all mappings, summed over the
	// documents. One mapping of 20,000 keys is about 2e8: roughly a second per
	// decode. Real configuration and translation files are far below this.
	yamlMaxKeyComparisons int64 = 200_000_000
)

// checkYAMLShape returns an error when data would cost too much to decode.
// Malformed YAML is not its concern: the real decode reports syntax errors,
// and parsing them is linear.
//
// The verdict is a function of the bytes, so it is kept by them
// (source_memo.go): the measuring pass parses the document, which would
// otherwise double the cost of every decode of a file that has not changed
// since it last passed.
func checkYAMLShape(data []byte) error {
	if len(data) > yamlMaxBytes {
		return fmt.Errorf("yaml document is %d bytes; the limit is %d", len(data), yamlMaxBytes)
	}
	if msg := yamlShapeMemo.get(func() string {
		if err := measureYAMLShape(data); err != nil {
			return err.Error()
		}
		return ""
	}, string(data)); msg != "" {
		return errors.New(msg)
	}
	return nil
}

// yamlShapeMemo holds checkYAMLShape's verdicts: "" for a document within
// the budget, else the refusal.
var yamlShapeMemo = newSourceMemo[string](16384, 4<<20)

func measureYAMLShape(data []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var comparisons int64
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if err == io.EOF {
				return nil
			}
			return nil
		}
		if err := yamlNodeCost(&doc, &comparisons); err != nil {
			return err
		}
	}
}

func yamlNodeCost(n *yaml.Node, comparisons *int64) error {
	if n == nil || n.Kind == yaml.AliasNode {
		return nil // an alias is not expanded here; yaml.v3 bounds alias expansion itself
	}
	if n.Kind == yaml.MappingNode {
		width := int64(len(n.Content) / 2)
		*comparisons += width * (width - 1) / 2
		if *comparisons > yamlMaxKeyComparisons {
			return fmt.Errorf("yaml is too large to process: its mappings hold too many keys (a single mapping of about 20,000 keys is the limit)")
		}
	}
	for _, c := range n.Content {
		if err := yamlNodeCost(c, comparisons); err != nil {
			return err
		}
	}
	return nil
}

// yamlUnmarshal is yaml.Unmarshal behind checkYAMLShape.
func yamlUnmarshal(data []byte, out any) error {
	if err := checkYAMLShape(data); err != nil {
		return err
	}
	return yaml.Unmarshal(data, out)
}
