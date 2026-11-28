package main

import (
	"log/slog"
	"os"

	"github.com/ordo-systems/keen-proxy/internal/daemon"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// startupOrLastGood returns the configuration the daemon starts with: the
// file at path, or, when it does not load, the last working configuration
// the daemon saved, together with the file's problems for the management
// pages. It returns loadErr when neither loads. The load error can quote
// share links with credentials, so the log names only the paths.
func startupOrLastGood(path string, log *slog.Logger) (*model.Config, *daemon.BrokenConfig, error) {
	cfg, loadErr := startupConfig(path, log)
	if loadErr == nil {
		return cfg, nil, nil
	}
	lastGood := daemon.LastGoodConfigPath(path)
	cfg, err := model.Load(lastGood)
	if err != nil {
		return nil, nil, loadErr
	}
	broken := &daemon.BrokenConfig{}
	if raw, err := os.ReadFile(path); err == nil {
		broken.Problems = model.ConfigProblems(raw, loadErr)
	}
	if info, err := os.Stat(lastGood); err == nil {
		broken.LastGood = info.ModTime()
	}
	log.Warn("configuration cannot be loaded; started with the last working configuration until a save replaces the file",
		"path", path, "last_good", lastGood)
	return cfg, broken, nil
}
