module github.com/garamsh/naru/tooling/qemu

go 1.26.0

require github.com/stretchr/testify v1.12.1

require (
	github.com/garamsh/mvmd/lib/runtimeapi v0.0.0-20261129020040-1bdd26773e83
	github.com/garamsh/naru/lib/orchapi v0.0.0-00010101000000-000000000000
	go.yaml.in/yaml/v3 v3.0.5
)

require (
	github.com/garamsh/naru/lib/atomicfile v0.0.0-00010101000000-000000000000 // indirect
	github.com/garamsh/naru/lib/machineapi v0.0.0-00010101000000-000000000000 // indirect
	go.yaml.in/yaml/v4 v4.0.0 // indirect
	golang.org/x/crypto v0.58.0 // indirect
)

require (
	github.com/garamsh/naru/lib/hostapi v0.0.0-00010101000000-000000000000
	github.com/garamsh/naru/lib/identity v0.0.0-00010101000000-000000000000
	github.com/garamsh/naru/lib/init v0.0.0-00010101000000-000000000000
	github.com/garamsh/naru/lib/iso9660 v0.0.0-00010101000000-000000000000
	github.com/garamsh/naru/lib/wire v0.0.0-00010101000000-000000000000
	golang.org/x/mod v0.43.0
	golang.org/x/net v0.62.0
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260928230214-8a89bd6388cc // indirect
	google.golang.org/grpc v1.85.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/garamsh/naru/lib/iso9660 => ../../lib/iso9660

replace github.com/garamsh/naru/lib/hostapi => ../../lib/hostapi

replace github.com/garamsh/naru/lib/identity => ../../lib/identity

replace github.com/garamsh/naru/lib/init => ../../lib/init

replace github.com/garamsh/naru/lib/atomicfile => ../../lib/atomicfile

replace github.com/garamsh/naru/lib/orchapi => ../../lib/orchapi

replace github.com/garamsh/naru/lib/wire => ../../lib/wire

replace github.com/garamsh/naru/lib/machineapi => ../../lib/machineapi
