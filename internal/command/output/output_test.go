package output

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	t.Parallel()

	t.Run("mixed batch prints only successes", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		format, quiet := "", false
		err := New(&format, &quiet, &stdout)(BatchResult{
			Operation: OperationBan,
			Results: []Result{{
				IPAddress: "203.0.113.1",
				Success:   true,
			}, {
				IPAddress: "203.0.113.2",
				Error:     "failed",
			}},
		})
		require.NoError(t, err)
		assert.Equal(t, "Banned 203.0.113.1\n", stdout.String())
	})

	t.Run("confirmation write failure is returned", func(t *testing.T) {
		t.Parallel()

		format, quiet := "", false
		err := New(&format, &quiet, failingWriter{})(BatchResult{
			Operation: OperationBan,
			Results: []Result{{
				IPAddress: "203.0.113.1",
				Success:   true,
			}},
		})

		require.ErrorContains(t, err, "write failed")
	})

	t.Run("query defaults to yaml", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		format, quiet := "", false
		require.NoError(t, New(&format, &quiet, &stdout)(sampleResult{IP: "203.0.113.1"}))
		assert.Equal(t, "ipAddress: 203.0.113.1\n", stdout.String())
	})

	t.Run("uses explicit format selected after writer creation", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		format, quiet := "", false
		write := New(&format, &quiet, &stdout)
		format = FormatJSON
		batch := BatchResult{
			Operation: OperationBan,
			Results: []Result{{
				IPAddress: "203.0.113.1",
				Success:   true,
			}},
			Succeeded: 1,
		}

		require.NoError(t, write(batch))

		var decoded BatchResult
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &decoded))
		assert.Equal(t, batch, decoded)
	})

	t.Run("quiet mode suppresses output after writer creation", func(t *testing.T) {
		t.Parallel()

		format, quiet := FormatJSON, false
		write := New(&format, &quiet, failingWriter{})
		quiet = true

		require.NoError(t, write(sampleResult{IP: "203.0.113.1"}))
	})
}
