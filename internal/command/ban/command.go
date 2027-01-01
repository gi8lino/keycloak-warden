package ban

import (
	"context"
	"fmt"
	"io"

	"github.com/containeroo/tinyflags"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/command/appflags"
	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/internal/ipaddress"
)

// sectionBan groups manual ban arguments in command help.
const sectionBan = "Manual ban"

// Register adds the authenticated manual-ban command and its flags.
func Register(
	root *tinyflags.Command,
	serverFlags *appflags.ServerFlags,
	write output.Writer,
	stderr io.Writer,
) {
	command := root.Command("ban", "Manually ban one or more IP addresses via the authenticated application API")
	command.SectionOrder(sectionBan)
	command.HideEnvs()
	command.Note("\nFlags can also be set using WARDEN__<FLAG_NAME> environment variables; for example WARDEN__ADMIN_TOKEN.")
	command.MinPositional(1)
	command.SetPositionalFinalizeAll(ipaddress.Unique)

	adminFlags := appflags.RegisterAdmin(command, serverFlags)
	routing := appflags.RegisterManualRouting(command)
	duration := command.Duration("duration", 0, "Manual ban lifetime").
		Section(sectionBan).
		Required().
		Validate(tinyflags.Between(bans.MinDuration, bans.MaxDuration)).
		Value()
	reason := command.String("reason", "", "Operator explanation").
		Section(sectionBan).
		Required().
		NotBlank().
		Validate(tinyflags.LengthBetween(1, bans.MaxReasonLength)).
		Value()

	command.RunFunc(func(ctx context.Context) error {
		if err := run(
			ctx,
			*adminFlags.ApplicationURL,
			adminFlags.AdminToken.Reveal(),
			command.Args(),
			*duration,
			*reason,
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
