module github.com/garamsh/mvmd/proxy

go 1.26.0

replace (
	github.com/garamsh/mvmd/lib/atomicfile => ../lib/atomicfile
	github.com/garamsh/mvmd/lib/connlimit => ../lib/connlimit
	github.com/garamsh/mvmd/lib/hostapi => ../lib/hostapi
	github.com/garamsh/mvmd/lib/identity => ../lib/identity
	github.com/garamsh/mvmd/lib/machineapi => ../lib/machineapi
	github.com/garamsh/mvmd/lib/wire => ../lib/wire
)

require (
	github.com/garamsh/mvmd/lib/atomicfile v0.0.0-00010101000000-000000000000
	github.com/garamsh/mvmd/lib/connlimit v0.0.0-00010101000000-000000000000
	github.com/garamsh/mvmd/lib/identity v0.0.0-00010101000000-000000000000
	github.com/garamsh/mvmd/lib/routeapi v0.0.0-00010101000000-000000000000
	github.com/garamsh/mvmd/lib/wire v0.0.0-00010101000000-000000000000
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/garamsh/mvmd/lib/machineapi v0.0.0-00010101000000-000000000000 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.60.0 // indirect
)

replace github.com/garamsh/mvmd/lib/routeapi => ../lib/routeapi
