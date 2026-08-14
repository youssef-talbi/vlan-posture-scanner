package main

import (
	"context"
	"fmt"
	"io"

	"tlsvlanscanner/internal/config"
)

// scanRunner adapts the command-layer scan logic to the interface the web viewer needs.
type scanRunner struct {
	verbose bool
}

// Validate loads and resolves a config without scanning, returning the same errors the CLI would.
func (scanRunner) Validate(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	// Resolve with an empty filter and disabled segments included.
	_, err = cfg.Resolve(config.Filter{IncludeDisabled: true})
	return err
}

// Run scans the named segments (empty means all enabled) and streams progress to w.
func (sr scanRunner) Run(ctx context.Context, configPath string, scopes []string, w io.Writer) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	resolved, err := cfg.Resolve(config.Filter{Names: scopes})
	if err != nil {
		return err
	}

	fmt.Fprintf(w, "scanning %d segment(s)\n", len(resolved))
	for i, sc := range resolved {
		select {
		case <-ctx.Done():
			return fmt.Errorf("scan cancelled")
		default:
		}
		fmt.Fprintf(w, "\n[%d/%d] %s\n", i+1, len(resolved), sc.Scope.Describe())
		res := scanScopeStreaming(ctx, cfg, sc, w)
		if res.Error != "" {
			if ctx.Err() != nil {
				return fmt.Errorf("scan cancelled")
			}
			fmt.Fprintf(w, "  failed: %s\n", res.Error)
			continue
		}
		switch {
		case res.Baseline:
			fmt.Fprintf(w, "  baseline recorded: %d finding(s)\n", res.New)
		case res.NewHighOrCritical > 0:
			fmt.Fprintf(w, "  %d NEW high/critical (%d new, %d fixed, %d open)\n",
				res.NewHighOrCritical, res.New, res.Fixed, res.Persisting)
		default:
			fmt.Fprintf(w, "  %d new, %d fixed, %d open\n", res.New, res.Fixed, res.Persisting)
		}
	}
	return nil
}
