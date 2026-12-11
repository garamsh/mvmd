module github.com/garamsh/mvmd/lib/layout

go 1.26.0

require (
	github.com/garamsh/mvmd/lib/identity v0.0.0-00010101000000-000000000000
	github.com/stretchr/testify v1.12.1
	go.yaml.in/yaml/v3 v3.0.5
)

require (
	github.com/garamsh/mvmd/lib/hostapi v0.0.0-00010101000000-000000000000 // indirect
	github.com/garamsh/mvmd/lib/machineapi v0.0.0-00010101000000-000000000000 // indirect
	github.com/garamsh/mvmd/lib/routeapi v0.0.0-00010101000000-000000000000 // indirect
	go.yaml.in/yaml/v4 v4.0.0 // indirect
)

require (
	github.com/garamsh/mvmd/lib/atomicfile v0.0.0-00010101000000-000000000000 // indirect
	github.com/garamsh/mvmd/lib/init v0.0.0-00010101000000-000000000000
	github.com/garamsh/mvmd/lib/wire v0.0.0-00010101000000-000000000000
	golang.org/x/crypto v0.60.0 // indirect
)

replace github.com/garamsh/mvmd/lib/hostapi => ../hostapi

replace github.com/garamsh/mvmd/lib/identity => ../identity

replace github.com/garamsh/mvmd/lib/atomicfile => ../atomicfile

replace github.com/garamsh/mvmd/lib/wire => ../wire

replace github.com/garamsh/mvmd/lib/init => ../init

replace github.com/garamsh/mvmd/lib/metrics => ../metrics

replace github.com/garamsh/mvmd/lib/orchapi => ../orchapi

replace github.com/garamsh/mvmd/lib/machineapi => ../machineapi

replace github.com/garamsh/mvmd/lib/routeapi => ../routeapi
