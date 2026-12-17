package output

import (
	"fmt"
	"io"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Operation identifies an administrative batch command in CLI output.
type Operation string

const (
	// OperationBan identifies a manual ban command.
	OperationBan Operation = "ban"
	// OperationUnban identifies a manual unban command.
	OperationUnban Operation = "unban"
)

// Result describes the outcome of one requested IP operation.
type Result struct {
	// IPAddress is the canonical IP on which the operation was attempted.
	IPAddress string `json:"ipAddress" yaml:"ipAddress"`
	// Success reports whether the API accepted the operation.
	Success bool `json:"success" yaml:"success"`
	// Ban is the returned decision record and sources when successful.
	Ban *model.Record `json:"ban,omitempty" yaml:"ban,omitempty"`
	// Error is the per-address error when unsuccessful.
	Error string `json:"error,omitempty" yaml:"error,omitempty"`
}

// BatchResult is a complete response for a multi-IP administrative command.
type BatchResult struct {
	// Operation identifies whether this batch is a ban or unban request.
	Operation Operation `json:"operation" yaml:"operation"`
	// Results contains one record per canonical requested address.
	Results []Result `json:"results" yaml:"results"`
	// Succeeded counts successful operations.
	Succeeded int `json:"succeeded" yaml:"succeeded"`
	// Failed counts individual IP operations that failed.
	Failed int `json:"failed" yaml:"failed"`
}

// writeBatchConfirmation prints accepted operations; command errors are reported separately on stderr.
func writeBatchConfirmation(writer io.Writer, batch BatchResult) error {
	var verb string
	switch batch.Operation {
	case OperationBan:
		verb = "Banned"
	case OperationUnban:
		verb = "Unbanned"
	default:
		return fmt.Errorf("unsupported operation %q", batch.Operation)
	}

	for _, result := range batch.Results {
		if !result.Success {
			continue
		}
		confirmation := verb
		if isPartialRelease(batch.Operation, result) {
			confirmation = "Partially released"
		}

		if _, err := fmt.Fprintf(writer, "%s %s\n", confirmation, result.IPAddress); err != nil {
			return err
		}
	}

	return nil
}

// isPartialRelease reports a successful release that leaves another destination banned.
func isPartialRelease(operation Operation, result Result) bool {
	return operation == OperationUnban && result.Ban != nil && result.Ban.Decision.State == model.DecisionBanned
}
