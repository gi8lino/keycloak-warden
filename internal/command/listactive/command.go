package listactive

import (
	"context"
	"fmt"
	"io"

	"github.com/containeroo/tinyflags"

	"github.com/gi8lino/keycloak-warden/internal/command/appflags"
	"github.com/gi8lino/keycloak-warden/internal/command/output"
)

// Register adds authenticated remote active-ban listing and its flags.
func Register(
	root *tinyflags.Command,
	serverFlags *appflags.ServerFlags,
	write output.Writer,
	stderr io.Writer,
) {
	command := root.Command("list-active", "List active security decisions via the authenticated application API")
	command.HideEnvs()
	command.NoPositional()
	command.Note("\nFlags can also be set using WARDEN__<FLAG_NAME> environment variables; for example WARDEN__ADMIN_TOKEN.")

	adminFlags := appflags.RegisterAdmin(command, serverFlags)

	command.RunFunc(func(ctx context.Context) error {
		if err := Run(
			ctx,
			*adminFlags.ApplicationURL,
			adminFlags.AdminToken.Reveal(),
			write,
			adminFlags.ClientOptions()...,
		); err != nil {
			fmt.Fprintln(stderr, err) // nolint:errcheck
			return err
		}

		return nil
	})
}
