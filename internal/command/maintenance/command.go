package maintenance

import (
	"context"
	"fmt"
	"io"

	"github.com/containeroo/tinyflags"

	"github.com/gi8lino/keycloak-warden/internal/command/appflags"
	"github.com/gi8lino/keycloak-warden/internal/command/output"
)

// Register adds authenticated remote database maintenance commands to the Warden CLI.
func Register(
	root *tinyflags.Command,
	serverFlags *appflags.ServerFlags,
	write output.Writer,
	stderr io.Writer,
) {
	command := root.Command("maintenance", "Inspect and run database maintenance through the authenticated application API")
	command.Note("\nFlags can also be set using WARDEN__<FLAG_NAME> environment variables; for example WARDEN__ADMIN_TOKEN.")
	command.RequireCommand()
	command.HideEnvs()

	registerOperation(command, serverFlags, write, stderr, ActionStatus, "Show the latest scheduled and manual maintenance results")
	registerOperation(command, serverFlags, write, stderr, ActionPrune, "Prune expired login failure observations")
	registerOperation(command, serverFlags, write, stderr, ActionOptimize, "Refresh SQLite query planner statistics")
}

// registerOperation binds one maintenance subcommand to the shared admin API flags.
func registerOperation(
	group *tinyflags.Command,
	serverFlags *appflags.ServerFlags,
	write output.Writer,
	stderr io.Writer,
	action Action,
	description string,
) {
	command := group.Command(string(action), description)
	command.HideEnvs()
	command.NoPositional()
	command.Note("\nFlags can also be set using WARDEN__<FLAG_NAME> environment variables; for example WARDEN__ADMIN_TOKEN.")

	adminFlags := appflags.RegisterAdmin(command, serverFlags)

	command.RunFunc(func(ctx context.Context) error {
		if err := Run(
			ctx,
			*adminFlags.ApplicationURL,
			adminFlags.AdminToken.Reveal(),
			action,
			write,
			adminFlags.ClientOptions()...,
		); err != nil {
			fmt.Fprintln(stderr, err) // nolint:errcheck
			return err
		}

		return nil
	})
}
