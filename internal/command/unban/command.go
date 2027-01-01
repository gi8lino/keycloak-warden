package unban

import (
	"context"
	"fmt"
	"io"

	"github.com/containeroo/tinyflags"

	"github.com/gi8lino/keycloak-warden/internal/command/appflags"
	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/internal/ipaddress"
)

// Register adds the authenticated unban command and its flags.
func Register(
	root *tinyflags.Command,
	serverFlags *appflags.ServerFlags,
	write output.Writer,
	stderr io.Writer,
) {
	command := root.Command("unban", "Unblock one or more IP addresses via the authenticated application API")
	command.HideEnvs()
	command.Note("\nFlags can also be set using WARDEN__<FLAG_NAME> environment variables; for example WARDEN__ADMIN_TOKEN.")
	command.MinPositional(1)
	command.SetPositionalFinalizeAll(ipaddress.Unique)

	adminFlags := appflags.RegisterAdmin(command, serverFlags)
	routing := appflags.RegisterManualRouting(command)

	command.RunFunc(func(ctx context.Context) error {
		if err := run(
			ctx,
			*adminFlags.ApplicationURL,
			adminFlags.AdminToken.Reveal(),
			command.Args(),
			routing(),
			write,
			adminFlags.ClientOptions()...,
		); err != nil {
			fmt.Fprintln(stderr, err) // nolint:errcheck
			return err
		}

		return nil
	})
}
