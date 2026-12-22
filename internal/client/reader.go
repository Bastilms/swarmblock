package client

import (
	"context"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/client/source"
)

// RunDockerReader is the docker-reader process: the only process with access to the Docker socket. It forwards
// the logs of the configured containers to the daemon over its own socket.
func RunDockerReader(ctx context.Context, cfg Config) error {
	if cfg.Sources.Docker == nil {
		return errNoDocker
	}
	d := cfg.Sources.Docker
	peer, err := uidOf(cfg.ServiceUser)
	if err != nil {
		return err
	}
	rc := source.ReaderConfig{
		DockerSocket:   d.DockerSocket,
		ReaderSocket:   d.ReaderSocket,
		PeerUID:        peer,
		ScanInterval:   5 * time.Second,
		MaxLinesPerSec: d.MaxLinesPerSec,
	}
	for _, c := range d.Containers {
		rc.Selectors = append(rc.Selectors, source.ReaderSelector{Name: c.Name, Label: c.Label, Source: sourceName(c.SourceName, c.Name)})
	}
	return source.RunDockerReader(ctx, rc)
}
