module github.com/garamsh/naru/proxy

go 1.26.0

replace (
	github.com/garamsh/naru/lib/atomicfile => ../lib/atomicfile
	github.com/garamsh/naru/lib/hostapi => ../lib/hostapi
	github.com/garamsh/naru/lib/identity => ../lib/identity
	github.com/garamsh/naru/lib/machineapi => ../lib/machineapi
	github.com/garamsh/naru/lib/wire => ../lib/wire
)

require (
	github.com/garamsh/naru/lib/atomicfile v0.0.0-00010101000000-000000000000
	github.com/garamsh/naru/lib/hostapi v0.0.0-00010101000000-000000000000
	github.com/garamsh/naru/lib/identity v0.0.0-00010101000000-000000000000
	github.com/garamsh/naru/lib/wire v0.0.0-00010101000000-000000000000
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/garamsh/naru/lib/machineapi v0.0.0-00010101000000-000000000000 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.58.0 // indirect
)
