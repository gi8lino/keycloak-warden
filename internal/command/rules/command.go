// Package rules exposes the embedded detection catalog through local commands.
package rules

import (
	"context"
	"fmt"
	"io"

	"github.com/containeroo/tinyflags"

	"github.com/gi8lino/keycloak-warden/internal/command/output"
)

// Register adds local built-in rule discovery and inspection commands.
func Register(root *tinyflags.Command, write output.Writer, stderr io.Writer) {
	command := root.Command("rules", "Discover embedded detection rules")
	command.RequireCommand()
	command.HideEnvs()

	list := command.Command("list", "List available built-in detection rules")
	list.HideEnvs()
	list.NoPositional()
	list.RunFunc(func(_ context.Context) error {
		if err := List(write); err != nil {
			fmt.Fprintln(stderr, err) // nolint:errcheck
			return err
		}

		return nil
	})

	inspect := command.Command("inspect", "Show the default definition of a built-in rule")
	inspect.HideEnvs()
	inspect.ExactPositional(1)
	inspect.RunFunc(func(_ context.Context) error {
		if err := Inspect(inspect.Args()[0], write); err != nil {
			fmt.Fprintln(stderr, err) // nolint:errcheck
			return err
		}

		return nil
	})
}
