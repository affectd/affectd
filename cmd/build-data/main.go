// Command build-data builds the threat-data file that devices download. The
// hourly workflow in the affectd/data repository runs it (decision 0018); it
// isn't part of affectd's releases.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/build"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stderr); err != nil {
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		slog.Error("build threat data", slog.Any("err", err))
		os.Exit(1)
	}
}

// errUsage means that the arguments are wrong. The usage has been printed.
var errUsage = errors.New("wrong arguments")

// run builds the file, or checks a signed one.
func run(ctx context.Context, args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("build-data", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "", "folder that holds the data file (required)")
	verify := flags.Bool("verify", false, "check the signed file in the folder as a device does, instead of building one")
	first := flags.Bool("first", false, "there is no release yet, so don't compare with the latest one")
	allowDrop := flags.Bool("allow-drop", false, "publish even if many reports are gone or cover fewer versions, after checking by hand")
	if err := flags.Parse(args); err != nil {
		return errUsage
	}
	if *dir == "" || flags.NArg() > 0 {
		flags.Usage()
		return errUsage
	}
	if *verify {
		return data.Verify(ctx, *dir)
	}
	temp, err := os.MkdirTemp("", "build-data-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp) //nolint:errcheck // a leftover temporary folder does no harm
	file, losses, err := build.File(ctx, temp, build.Options{First: *first, AllowDrop: *allowDrop})
	if err != nil {
		return err
	}
	return write(*dir, file, losses)
}

// lossesFile is the text of the issue that the workflow opens. There is none if
// no report covers less than before.
const lossesFile = "lost-reports.md"

func write(dir string, file []byte, losses []build.Loss) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if len(losses) > 0 {
		if err := os.WriteFile(filepath.Join(dir, lossesFile), []byte(build.LossReport(losses)), 0o600); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, data.FileName), file, 0o600)
}
