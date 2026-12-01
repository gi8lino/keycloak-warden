package unban

import (
	"context"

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
) {
	command := root.Command("unban", "Unblock one or more IP addresses via the authenticated application API")
	command.HideEnvs()
	command.Note("\nFlags can also be set using WARDEN__<FLAG_NAME> environment variables; for example WARDEN__ADMIN_TOKEN.")
	command.MinPositional(1)
	command.SetPositionalFinalizeAll(ipaddress.Unique)

	adminFlags := appflags.RegisterAdmin(command, serverFlags)
	routing := appflags.RegisterManualRouting(command)

	command.Run(func(ctx context.Context) error {
		return run(
			ctx,
			*adminFlags.ApplicationURL,
			*adminFlags.AdminToken,
			command.Args(),
			routing(),
			write,
			adminFlags.ClientOptions()...,
		)
	})
}
