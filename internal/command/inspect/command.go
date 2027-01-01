package inspect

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

// Register adds authenticated remote decision inspection and its flags.
func Register(
	root *tinyflags.Command,
	serverFlags *appflags.ServerFlags,
	write output.Writer,
	stderr io.Writer,
) {
	command := root.Command("inspect", "Inspect security decisions by ID via the authenticated application API")
	command.HideEnvs()
	command.Note("\nFlags can also be set using WARDEN__<FLAG_NAME> environment variables; for example WARDEN__ADMIN_TOKEN.")
	command.MinPositional(1)
	command.SetPositionalValidate(func(id string) error {
		if !model.ValidID(id) {
			return errors.New("invalid decision ID")
		}
		return nil
	})

	adminFlags := appflags.RegisterAdmin(command, serverFlags)
	page := command.Int("history-page", 1, "One-based delivery-history page").
		Placeholder("NUMBER").
		OneOfGroup("history").
		Validate(tinyflags.Positive[int]()).
		Value()
	allFlag := command.Bool("history-all", false, "Fetch every delivery-history page").
		OneOfGroup("history").
		Value()

	command.RunFunc(func(ctx context.Context) error {
		if err := Run(
			ctx,
			*adminFlags.ApplicationURL,
			adminFlags.AdminToken.Reveal(),
			command.Args(),
			*page,
			*allFlag,
			write,
			adminFlags.ClientOptions()...,
		); err != nil {
			fmt.Fprintln(stderr, err) // nolint:errcheck
			return err
		}

		return nil
	})
}
