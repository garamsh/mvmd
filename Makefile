.PHONY: lint format format-apply test build audit generate generate-check ci release

# The one statement of the Go toolchain is the toolchain line of go.work.
export GOTOOLCHAIN := $(shell sed -n 's/^toolchain //p' go.work)
# The generator is pinned in its own module, which workspace mode refuses.
PROTOGEN = $(CURDIR)/tooling/protogen/go.mod
TOOL_ENV = GOWORK=off
BUF = $(TOOL_ENV) go tool -modfile=$(PROTOGEN) buf

# The modules every check covers: the ones go.work lists, so a new module
# joins by adding its use line there.
MODULES := $(shell GOTOOLCHAIN=$(GOTOOLCHAIN) go list -m -f '{{.Dir}}')

define each_module
@set -e; \
n=0; \
for dir in $(MODULES); do n=$$((n+1)); $(1); done; \
if [ "$$n" -eq 0 ]; then echo "$@: go.work lists no module" >&2; exit 1; fi; \
echo "$@: covered $$n module(s) selected by go list -m over go.work"
endef

# count_packages prints the packages ./... selects in $$dir and fails on zero.
define count_packages
p=$$(cd "$$dir" && go list ./... | wc -l); \
echo "$@: $$dir: ./... selects $$p package(s)"; \
if [ "$$p" -eq 0 ]; then echo "$@: $$dir: no packages" >&2; exit 1; fi
endef

# The Rust workspaces every check covers, each a directory holding a virtual manifest, and the
# binary crates of them that ship, as workspace:crate, built for the static musl target.
RUST_WORKSPACES := guest-agent converter lib/initrd
RUST_BINARIES := guest-agent:guest-agent converter:converter
RUST_TARGET := $(shell uname -m)-unknown-linux-musl
# The pinned erofs-utils tools, built by converter/mkfs-erofs/build.sh. mkfs.erofs goes into the
# converter's initrd; the tests read what it writes with fsck.erofs.
EROFS_UTILS := converter/target/erofs-utils
EROFS_UTILS_BUILD := converter/target/erofs-utils-build
# A RUSTFLAGS that caps lints would let a denied lint pass, so no cargo call inherits one.
CARGO = env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS cargo

define each_rust
@set -e; \
n=0; \
for ws in $(RUST_WORKSPACES); do n=$$((n+1)); ( cd "$$ws"; $(1) ); done; \
if [ "$$n" -eq 0 ]; then echo "$@: RUST_WORKSPACES lists no workspace" >&2; exit 1; fi; \
echo "$@: covered $$n Rust workspace(s) listed in RUST_WORKSPACES"
endef

# count_members prints the packages --workspace selects in $$ws and fails on zero.
define count_members
m=$$($(CARGO) metadata --no-deps --format-version 1 | grep -o '"manifest_path"' | wc -l); \
echo "$@: $$ws: --workspace selects $$m member(s) per cargo metadata --no-deps"; \
if [ "$$m" -eq 0 ]; then echo "$@: $$ws: no members" >&2; exit 1; fi
endef

# The tests of test-firecracker, test-cloud-hypervisor and test-e2e are behind build tags (e2e_real for e2e/), so vet reads them again with them.
lint:
	$(call each_module, $(count_packages); (cd "$$dir" && go vet ./... && go vet -tags firecracker_real,cloud_hypervisor_real,e2e_real ./... && \
	  { fix=$$(go fix -diff -tags firecracker_real,cloud_hypervisor_real,e2e_real ./... 2>&1) || { echo "$$fix" >&2; echo "$@: $$dir: go fix would change the files above; run go fix with the tags" >&2; exit 1; }; } && \
	  echo "$@: $$dir: go fix -diff over the $$p package(s) of ./... with the build tags found nothing to change" && \
	  if [ -f buf.yaml ]; then \
	    lib=$$($(TOOL_ENV) go list -m -f '{{.Version}}' google.golang.org/protobuf); \
	    gen=$$($(TOOL_ENV) go list -modfile=$(PROTOGEN) -m -f '{{.Version}}' google.golang.org/protobuf); \
	    if [ "$$lib" != "$$gen" ]; then echo "$@: $$dir: protobuf $$lib in go.mod but protoc-gen-go $$gen in tooling/protogen" >&2; exit 1; fi; \
	    echo "$@: $$dir: protobuf runtime and protoc-gen-go are both $$lib"; \
	    $(BUF) lint && echo "$@: $$dir: buf lint ok"; \
	  fi))
	$(call each_rust, $(count_members); \
	  $(CARGO) clippy --workspace --all-targets --locked -- -D warnings; \
	  if [ -f buf.yaml ]; then \
	    (cd $(CURDIR)/tooling/protogen && $(BUF) lint "$(CURDIR)/$$ws") && echo "$@: $$ws: buf lint ok"; \
	  fi)

format:
	$(call each_module, \
	files=$$(cd "$$dir" && git ls-files --cached --others --exclude-standard -z -- '*.go' | tr -cd '\0' | wc -c); \
	echo "$@: $$dir: $$files .go file(s) selected by git ls-files --cached --others --exclude-standard"; \
	if [ "$$files" -eq 0 ]; then echo "$@: $$dir: no .go files" >&2; exit 1; fi; \
	bad=$$(cd "$$dir" && git ls-files --cached --others --exclude-standard -z -- '*.go' | xargs -0 gofmt -l); \
	if [ -n "$$bad" ]; then echo "$$bad" >&2; echo "$@: $$dir: unformatted files above" >&2; exit 1; fi)
	$(call each_rust, \
	  files=$$($(CARGO) fmt --all --check -- -v 2>&1 | grep -c '^Formatting ' || true); \
	  echo "$@: $$ws: cargo fmt follows the module tree and checked $$files .rs file(s)"; \
	  if [ "$$files" -eq 0 ]; then echo "$@: $$ws: no .rs files" >&2; exit 1; fi; \
	  $(CARGO) fmt --all --check)

format-apply:
	$(call each_module, (cd "$$dir" && git ls-files --cached --others --exclude-standard -z -- '*.go' | xargs -0 gofmt -w))
	$(call each_rust, $(CARGO) fmt --all)

# erofs-utils builds mkfs.erofs and fsck.erofs, statically linked, from pinned sources. The script
# builds each twice and fails unless the two are identical; it skips the work when its pins are
# unchanged since the last build, and `rebuild` forces it.
.PHONY: erofs-utils rebuild-erofs-utils
erofs-utils:
	@converter/mkfs-erofs/build.sh $(EROFS_UTILS_BUILD) $(EROFS_UTILS)

rebuild-erofs-utils:
	@converter/mkfs-erofs/build.sh $(EROFS_UTILS_BUILD) $(EROFS_UTILS) --rebuild

# The converter's tests convert with the pinned mkfs.erofs and read the result with fsck.erofs.
test: export MKFS_EROFS := $(CURDIR)/$(EROFS_UTILS)/mkfs.erofs
test: export FSCK_EROFS := $(CURDIR)/$(EROFS_UTILS)/fsck.erofs
# The daemon's channel tests run the host-side Guest Agent binary, which the line below builds for
# the host and names to them.
test: export GUEST_AGENT_CHANNEL := $(CURDIR)/guest-agent/target/debug/guest-agent-channel
# The daemon's Converter channel tests run the host-side converter binary, built and named the same
# way.
test: export CONVERTER_CHANNEL := $(CURDIR)/converter/target/debug/converter-channel
# The glob cases the Guest Agent and the daemon's in-memory Guest are each held to are one file in
# two places, since a unit reads only its own files. The first step of test fails unless the two are
# equal.
GLOB_CASES := guest-agent/crates/guest-agent/testdata/glob_cases.tsv daemon/internal/machine/memory/testdata/glob_cases.tsv
test: erofs-utils
	@cmp $(GLOB_CASES)
	@echo "$@: the glob cases of the Guest Agent and of the in-memory Guest are one file of $$(grep -vc '^#' $(firstword $(GLOB_CASES))) case(s)"
	$(call each_rust, $(count_members); $(CARGO) test --workspace --locked)
	cd guest-agent && $(CARGO) build --locked -p guest-agent --bin guest-agent-channel
	cd converter && $(CARGO) build --locked -p converter --bin converter-channel
	$(call each_module, $(count_packages); (cd "$$dir" && go test -v ./...))

# test-firecracker boots the pinned Firecracker on the pinned kernel with the Guest Agent's initrd,
# through the Driver, as the user running it. It needs read and write access to /dev/kvm, and it is
# not part of ci: a runner without KVM would fail it, so the pipeline runs it as a job of its own.
# tooling/firecracker/fetch.sh fetches the two inputs by their pinned digests; a missing input fails
# the tests and never skips them.
.PHONY: guest-initrd test-firecracker test-cloud-hypervisor
guest-initrd:
	$(call initrd_twice,guest-agent,)

test-firecracker: guest-initrd
	@set -e; \
	tooling/firecracker/fetch.sh tooling/firecracker/target; \
	set -a; . tooling/firecracker/target/inputs.env; set +a; \
	export MVMD_INITRD=$(CURDIR)/guest-agent/target/initrd.cpio; \
	export MVMD_INITRD_SHA256=$$(sha256sum $(CURDIR)/guest-agent/target/initrd.cpio | cut -d' ' -f1); \
	log=$$(mktemp); trap 'rm -f "$$log"' EXIT; \
	if ! (cd daemon && go test -tags firecracker_real -count=1 -v -run '^TestReal_' ./internal/firecracker/) >"$$log" 2>&1; then cat "$$log"; exit 1; fi; \
	cat "$$log"; \
	n=$$(grep -c '^--- PASS: TestReal_' "$$log" || true); \
	echo "$@: $$n test(s) passed, selected by -run '^TestReal_' under the firecracker_real tag"; \
	if [ "$$n" -eq 0 ]; then echo "$@: no test ran" >&2; exit 1; fi

# test-cloud-hypervisor does the same for the pinned Cloud Hypervisor, through its Driver. The kernel
# is the one tooling/firecracker/fetch.sh pins, so that script runs for it as well; the two inputs
# files are sourced together. Like test-firecracker it is not part of ci and a missing input fails.
test-cloud-hypervisor: guest-initrd
	@set -e; \
	tooling/firecracker/fetch.sh tooling/firecracker/target; \
	tooling/cloud-hypervisor/fetch.sh tooling/cloud-hypervisor/target; \
	set -a; . tooling/firecracker/target/inputs.env; . tooling/cloud-hypervisor/target/inputs.env; set +a; \
	export MVMD_INITRD=$(CURDIR)/guest-agent/target/initrd.cpio; \
	export MVMD_INITRD_SHA256=$$(sha256sum $(CURDIR)/guest-agent/target/initrd.cpio | cut -d' ' -f1); \
	log=$$(mktemp); trap 'rm -f "$$log"' EXIT; \
	if ! (cd daemon && go test -tags cloud_hypervisor_real -count=1 -v -run '^TestReal_' ./internal/cloudhypervisor/) >"$$log" 2>&1; then cat "$$log"; exit 1; fi; \
	cat "$$log"; \
	n=$$(grep -c '^--- PASS: TestReal_' "$$log" || true); \
	echo "$@: $$n test(s) passed, selected by -run '^TestReal_' under the cloud_hypervisor_real tag"; \
	if [ "$$n" -eq 0 ]; then echo "$@: no test ran" >&2; exit 1; fi

# test-e2e runs the end-to-end tests of e2e/: the built mvmd and mvmd-supervisor on the pinned
# kernel and on the Driver E2E_DRIVER selects (firecracker, the default, or cloud-hypervisor) over
# its pinned VMM binary, with the Guest Agent's and the converter's initrds, against a registry the
# tests serve themselves. The tests pull images through the runtime API, read what the converter
# microVM made, and check the pre-boot check of the cache. They run as root, and under passwordless
# sudo when this user is not; they need read and write access to /dev/kvm and a Linux with
# fs-verity on ext4 and loop mounts. Like test-firecracker, it is not part of ci and a missing
# input fails the tests and never skips them. E2E_DRIVER is the one selection input: the tests are
# the same under both Drivers, and a name that is neither fails the run.
E2E_DRIVER ?= firecracker
.PHONY: converter-initrd test-e2e
converter-initrd: erofs-utils
	$(call initrd_twice,converter,"$$workspace/target/erofs-utils/mkfs.erofs")

test-e2e: guest-initrd converter-initrd
	@set -e; \
	mkdir -p e2e/target; \
	(cd daemon && go build -o $(CURDIR)/e2e/target/mvmd ./cmd/mvmd && go build -o $(CURDIR)/e2e/target/mvmd-supervisor ./cmd/mvmd-supervisor); \
	case "$(E2E_DRIVER)" in firecracker|cloud-hypervisor) ;; *) echo "$@: E2E_DRIVER is \"$(E2E_DRIVER)\", not firecracker or cloud-hypervisor" >&2; exit 1;; esac; \
	tooling/firecracker/fetch.sh tooling/firecracker/target; \
	set -a; . tooling/firecracker/target/inputs.env; set +a; \
	if [ "$(E2E_DRIVER)" = cloud-hypervisor ]; then \
		tooling/cloud-hypervisor/fetch.sh tooling/cloud-hypervisor/target; \
		set -a; . tooling/cloud-hypervisor/target/inputs.env; set +a; \
	fi; \
	export MVMD_E2E_DRIVER=$(E2E_DRIVER); \
	export MVMD_INITRD=$(CURDIR)/guest-agent/target/initrd.cpio; \
	export MVMD_INITRD_SHA256=$$(sha256sum $(CURDIR)/guest-agent/target/initrd.cpio | cut -d' ' -f1); \
	export MVMD_E2E_CONVERTER_INITRD=$(CURDIR)/converter/target/initrd.cpio; \
	export MVMD_E2E_CONVERTER_INITRD_SHA256=$$(sha256sum $(CURDIR)/converter/target/initrd.cpio | cut -d' ' -f1); \
	export MVMD_E2E_MVMD=$(CURDIR)/e2e/target/mvmd; \
	export MVMD_E2E_SUPERVISOR=$(CURDIR)/e2e/target/mvmd-supervisor; \
	export FSCK_EROFS=$(CURDIR)/$(EROFS_UTILS)/fsck.erofs; \
	log=$$(mktemp); trap 'rm -f "$$log"' EXIT; \
	if ! (cd e2e && go test -tags e2e_real -count=1 -v -run '^TestE2E_' ./...) >"$$log" 2>&1; then cat "$$log"; exit 1; fi; \
	cat "$$log"; \
	n=$$(grep -c '^--- PASS: TestE2E_' "$$log" || true); \
	echo "$@: $$n test(s) passed under $(E2E_DRIVER), selected by -run '^TestE2E_' under the e2e_real tag"; \
	if [ "$$n" -eq 0 ]; then echo "$@: no test ran" >&2; exit 1; fi

build: rebuild-erofs-utils
	$(call each_module, $(count_packages); (cd "$$dir" && go build ./...))
	$(call each_rust, $(count_members); $(CARGO) build --workspace --locked; \
	  for pair in $(RUST_BINARIES); do \
	    if [ "$${pair%%:*}" = "$$ws" ]; then \
	      bin="$${pair#*:}"; \
	      $(CARGO) build --release --locked --target $(RUST_TARGET) -p "$$bin"; \
	      echo "$@: $$ws: built $$bin for $(RUST_TARGET)"; \
	    fi; \
	  done)
	$(call initrd_twice,guest-agent,)
	$(call initrd_twice,converter,"$$workspace/target/erofs-utils/mkfs.erofs")

# Each initrd is part of build: it is written to <workspace>/target/initrd.cpio and its digest
# printed. The binary is built a second time in a fresh target directory, and build fails unless
# that build gives the same digest: the initrd is reproducible. The build line clears RUSTC_WRAPPER,
# so neither build is answered from a compiler cache and the digest comparison reflects the compiler
# rather than the cache. The workspace, Cargo's home and the
# target directory are remapped to fixed names, so no path of the machine that builds is in the
# binary, and the digest does not depend on where the checkout is. The converter's initrd also
# holds the pinned mkfs.erofs, which build.sh has built twice and compared.
# build_initrd takes the target directory, the output, the build's number, the crate and the
# files the initrd holds beside the crate's binary.
define build_initrd
CARGO_TARGET_DIR="$(1)" RUSTC_WRAPPER= $(CARGO) build --release --locked --target $(RUST_TARGET) -p $(4) \
  --config "build.rustflags=[\"--remap-path-prefix=$$workspace=/build\", \"--remap-path-prefix=$$cargo_home=/cargo\", \"--remap-path-prefix=$(1)=/build/target\"]"; \
$(CARGO) run --locked --quiet -p mkinitrd -- "$(1)/$(RUST_TARGET)/release/$(4)" $(5) "$(2)"; \
echo "$@: $(4) build $(3): $$(sha256sum "$(2)" | cut -d' ' -f1)  $$(wc -c < "$(2)") bytes"
endef

# initrd_twice takes the crate, which names its workspace directory, and the files its initrd
# holds beside its binary.
define initrd_twice
@set -e; \
cd $(1); \
workspace=$$PWD; \
cargo_home=$${CARGO_HOME:-$$HOME/.cargo}; \
fresh=$$(mktemp -d); \
trap 'rm -rf "$$fresh"' EXIT; \
$(call build_initrd,$$workspace/target,target/initrd.cpio,1,$(1),$(2)); \
$(call build_initrd,$$fresh/target,$$fresh/initrd.cpio,2,$(1),$(2)); \
if ! cmp -s target/initrd.cpio "$$fresh/initrd.cpio"; then echo "$@: the two $(1) initrd builds differ" >&2; exit 1; fi; \
echo "$@: both $(1) initrd builds give $$(sha256sum target/initrd.cpio | cut -d' ' -f1)"
endef

# audit checks each Rust workspace's dependencies against the RustSec advisories and its sources.
# It fetches the advisory database, so it needs the network and is not part of ci.
audit:
	$(call each_rust, $(count_members); $(CARGO) deny --locked check advisories sources)

# generate regenerates the committed output of every module that has a buf.gen.yaml.
generate:
	$(call each_module, if [ -f "$$dir/buf.gen.yaml" ]; then (cd "$$dir" && $(BUF) generate) && echo "$@: $$dir: generated"; fi)

# generate-check fails when regenerating changes a file of a module that has a buf.gen.yaml.
generate-check:
	$(call each_module, if [ -f "$$dir/buf.gen.yaml" ]; then \
	  snap() { (cd "$$dir" && git ls-files --cached --others --exclude-standard -z | xargs -0 sha256sum); }; \
	  before=$$(snap); \
	  (cd "$$dir" && $(BUF) generate); \
	  after=$$(snap); \
	  if [ "$$before" != "$$after" ]; then echo "$@: $$dir: regenerating changed files" >&2; exit 1; fi; \
	  echo "$@: $$dir: regenerating changed nothing ($$(printf '%s\n' "$$before" | wc -l) files compared)"; \
	fi)

# release builds the assets of a release into build/release, for the architecture of the machine
# running it: mvmd and mvmd-supervisor, and the Guest Agent's and the converter's initrds, which
# the two initrd targets build twice and compare. Every file is named for what it is, VERSION and
# the architecture, and SHA256SUMS lists them all, so a file added to the directory is an asset.
# Go builds with -trimpath and -buildvcs=false and without cgo, so the binaries do not depend on
# the checkout's path, its history or the host's libc. The release workflow signs SHA256SUMS.
# VERSION is the tag the release is cut for and has no default.
RELEASE_DIR := build/release
RELEASE_ARCH := $(if $(filter x86_64,$(shell uname -m)),amd64,$(if $(filter aarch64 arm64,$(shell uname -m)),arm64,$(error release: no architecture for $(shell uname -m))))
.PHONY: release
release: guest-initrd converter-initrd
	@set -e; \
	if ! printf '%s' "$(VERSION)" | grep -Eq '^v[0-9A-Za-z][0-9A-Za-z.+-]*$$'; then \
	  echo "$@: VERSION is \"$(VERSION)\", not a tag name starting with v" >&2; exit 1; fi; \
	rm -rf $(RELEASE_DIR); mkdir -p $(RELEASE_DIR); \
	for bin in mvmd mvmd-supervisor; do \
	  (cd daemon && CGO_ENABLED=0 GOOS=linux GOARCH=$(RELEASE_ARCH) go build -trimpath -buildvcs=false -o $(CURDIR)/$(RELEASE_DIR)/$$bin-$(VERSION)-linux-$(RELEASE_ARCH) ./cmd/$$bin); \
	done; \
	cp guest-agent/target/initrd.cpio $(RELEASE_DIR)/guest-agent-initrd-$(VERSION)-linux-$(RELEASE_ARCH).cpio; \
	cp converter/target/initrd.cpio $(RELEASE_DIR)/converter-initrd-$(VERSION)-linux-$(RELEASE_ARCH).cpio; \
	(cd $(RELEASE_DIR) && sha256sum -- * >../SHA256SUMS && mv ../SHA256SUMS SHA256SUMS); \
	n=$$(wc -l <$(RELEASE_DIR)/SHA256SUMS); \
	echo "$@: $$n asset(s) for $(VERSION) linux/$(RELEASE_ARCH), selected by listing $(RELEASE_DIR) after the build"; \
	if [ "$$n" -ne 4 ]; then echo "$@: expected 4 assets" >&2; exit 1; fi; \
	cat $(RELEASE_DIR)/SHA256SUMS

ci: lint format generate-check test build
