// Package retrydelivery exposes authenticated explicit delivery retries.
package retrydelivery

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/containeroo/tinyflags"

	"github.com/gi8lino/keycloak-warden/internal/command/appflags"
	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Register binds one decision ID and destination to a revision-guarded retry request.
func Register(root *tinyflags.Command, serverFlags *appflags.ServerFlags, write output.Writer, stderr io.Writer) {
	command := root.Command("retry-delivery", "Retry an exhausted delivery by decision ID and destination")
	command.HideEnvs()
	command.Note("\nArguments: DECISION_ID DESTINATION. Flags can also be set using WARDEN__<FLAG_NAME> environment variables.")
	command.ExactPositional(2)
	command.SetPositionalValidateAll(func(args []string) error {
		if len(args) == 2 && !model.ValidID(args[0]) {
			return errors.New("invalid decision ID")
		}
		return nil
	})

	adminFlags := appflags.RegisterAdmin(command, serverFlags)
	revision := command.Int("revision", 0, "Expected current decision revision").
		Required().
		Validate(tinyflags.Positive[int]()).
		Value()
	actor := command.String("actor", "", "Operator identity for the retry audit record").
		Required().
		NotBlank().
		Value()

	command.RunFunc(func(ctx context.Context) error {
		args := command.Args()

		if err := Run(ctx, *adminFlags.ApplicationURL, adminFlags.AdminToken.Reveal(), model.RetryRequest{
			DecisionID:  args[0],
			Revision:    int64(*revision),
			Destination: args[1],
			Actor:       *actor,
		}, write, adminFlags.ClientOptions()...); err != nil {
			fmt.Fprintln(stderr, err) // nolint:errcheck
			return err
		}

		return nil
	})
}
