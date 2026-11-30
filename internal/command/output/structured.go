package output

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v4"
)

const (
	// FormatJSON renders a single JSON document.
	FormatJSON = "json"
	// FormatYAML renders a single YAML document.
	FormatYAML = "yaml"
)

// NewStructured creates a writer that reads the selected structured format at write time.
func NewStructured(format *string, writer io.Writer) Writer {
	return func(value any) error {
		if format == nil {
			return errors.New("output format is not configured")
		}

		return writeStructured(*format, writer, value)
	}
}

// writeStructured serializes one value in the requested format.
func writeStructured(format string, writer io.Writer, value any) error {
	switch format {
	case FormatJSON:
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")

		return encoder.Encode(value)

	case FormatYAML:
		dumper, err := yaml.NewDumper(
			writer,
			yaml.WithIndent(2),
			yaml.WithCompactSeqIndent(false),
		)
		if err != nil {
			return err
		}

		if err := dumper.Dump(value); err != nil {
			return err
		}

		return dumper.Close()
	default:
		return fmt.Errorf("unsupported output format %q", format)
	}
}
