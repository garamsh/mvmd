package api

import "github.com/garamsh/mvmd/host/internal/mvmd"

func mvmdDisk(id string) mvmd.Disk { return mvmd.Disk{ID: id, SizeBytes: 1} }
