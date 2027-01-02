package main

import (
	"errors"

	"github.com/spf13/cobra"
)

var upgradeCmd = &cobra.Command{
	Use:           "upgrade",
	Short:         "Disabled on custom fork (update via git pull && go build).",
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("fsb upgrade is disabled on this custom fork to protect local features; update via: git pull && go build -o fsb ./cmd/fsb")
	},
}

func init() {
	upgradeCmd.Flags().Bool("check", false, "Only show if there is a new version")
}
