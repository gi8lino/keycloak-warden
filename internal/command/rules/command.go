// Package rules exposes the embedded detection catalog through local commands.
package rules

import (
	"context"

	"github.com/containeroo/tinyflags"

	"github.com/gi8lino/keycloak-warden/internal/command/output"
)

// Register adds local built-in rule discovery and inspection commands.
func Register(root *tinyflags.Command, write output.Writer) {
	command := root.Command("rules", "Discover embedded detection rules")
	command.RequireCommand()
	command.HideEnvs()

	list := command.Command("list", "List available built-in detection rules")
	list.HideEnvs()
	list.NoPositional()
	list.Run(func(_ context.Context) error {
		return List(write)
	})

	inspect := command.Command("inspect", "Show the default definition of a built-in rule")
	inspect.HideEnvs()
	inspect.ExactPositional(1)
	inspect.Run(func(_ context.Context) error {
		return Inspect(inspect.Args()[0], write)
	})
}
