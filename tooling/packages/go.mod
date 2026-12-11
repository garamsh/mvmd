module github.com/garamsh/mvmd/tooling/packages

go 1.26.0

replace github.com/garamsh/mvmd/lib/wire => ../../lib/wire

require (
	github.com/garamsh/mvmd/lib/wire v0.0.0-00010101000000-000000000000
	github.com/klauspost/compress v1.20.5
	github.com/stretchr/testify v1.12.1
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect
