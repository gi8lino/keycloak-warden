// Package output formats command results for interactive and structured output.
package output

import "io"

// Writer writes one complete command result using the selected output policy.
type Writer func(any) error

// New creates a writer that reads the selected format and quiet mode at write time.
func New(format *string, quiet *bool, writer io.Writer) Writer {
	return func(value any) error {
		if *quiet {
			return nil
		}

		if *format != "" {
			return writeStructured(*format, writer, value)
		}

		// Ban/unban batches use concise confirmations; other results fall back to YAML.
		if batch, ok := value.(BatchResult); ok {
			return writeBatchConfirmation(writer, batch)
		}

		return writeStructured(FormatYAML, writer, value)
	}
}
