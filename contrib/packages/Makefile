# Makefile — helpers for preparing Fedora package sources and building SRPMs.
#
# Quick start:
#   make sources   # create source tarball + filtered vendor tarball [needs network]
#   make spec      # generate pqpn.spec from pqpn.spec.in
#   make srpm      # build an SRPM in the current directory
#   make mock      # rebuild the SRPM in a clean mock chroot
#
# Override GIT_REF to build from a tag:
#   make sources GIT_REF=v0.1.0
#
# Requires: git, cargo, cargo-vendor-filterer, rpmbuild
# For 'mock': mock package and membership in the 'mock' group
# For 'copr-build': copr-cli configured with your API token

SHELL       := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DELETE_ON_ERROR:

SPEC_IN  := pqpn.spec.in
SPEC_OUT := pqpn.spec

REPOROOT := $(abspath $(dir $(abspath $(lastword $(MAKEFILE_LIST))))/../..)

NAME    := pqpn
VERSION := $(shell python3 -c \
    "import tomllib; print(tomllib.load(open('$(REPOROOT)/Cargo.toml','rb'))['workspace']['package']['version'])")

TARBALL        := $(NAME)-$(VERSION).tar.gz
VENDOR_TARBALL := $(NAME)-$(VERSION)-vendor.tar.gz

CHECKDEPS    := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))check-crate-deps.sh
FILTERVENDOR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))filter-vendor-fedora.sh

SYSTEM_CRATES := system-crates.txt

EXTRA_SOURCES := pqpn-server.service pqpn-server nm-pqpn-service \
                 pqpn.sysusers pqpn.tmpfiles server.toml.example

GIT_REF ?= HEAD

SNAPDATE   := $(shell TZ=UTC git -C "$(REPOROOT)" log -1 --format=%cd --date=format-local:%Y%m%d%H%M $(GIT_REF) 2>/dev/null)
SNAPCOMMIT := $(shell git -C "$(REPOROOT)" rev-parse --short $(GIT_REF) 2>/dev/null)
RELEASE    := 1.$(SNAPDATE).git$(SNAPCOMMIT)
FULLCOMMIT := $(shell git -C "$(REPOROOT)" rev-parse $(GIT_REF) 2>/dev/null)

TARBALL_REF := .$(TARBALL).ref
SRPM        := $(NAME)-$(VERSION)-$(RELEASE)$(shell rpm --eval %dist).src.rpm

MOCK_CONFIG ?= fedora-rawhide-x86_64
RUST_DEPS_REPO := https://download.copr.fedorainfracloud.org/results/abbra/rust-deps/$(MOCK_CONFIG)/

.PHONY: all sources tarball vendor spec srpm mock lint check-deps copr-build clean help

all: sources

help:
	@echo "Targets:"
	@echo "  sources     create the source and vendor tarballs"
	@echo "  tarball     create $(TARBALL) from GIT_REF=$(GIT_REF)"
	@echo "  vendor      create $(VENDOR_TARBALL) + $(SYSTEM_CRATES)  [needs network]"
	@echo "  spec        generate $(SPEC_OUT) from $(SPEC_IN)"
	@echo "  srpm        build SRPM (Release: $(RELEASE)%{?dist})"
	@echo "  mock        rebuild SRPM in mock chroot (MOCK_CONFIG=$(MOCK_CONFIG))"
	@echo "  lint        run rpmlint on the generated $(SPEC_OUT)"
	@echo "  check-deps  report which Cargo.lock crates are available as system packages"
	@echo "  copr-build  submit the SRPM to COPR  (COPR=owner/project required)"
	@echo "              example: make copr-build COPR=abbra/pqpn"
	@echo "  clean       remove generated sources and the generated spec"
	@echo ""
	@echo "Snapshot: GIT_REF=$(GIT_REF)  date=$(SNAPDATE)  commit=$(SNAPCOMMIT)"

sources: tarball vendor

tarball: $(TARBALL)
$(TARBALL_REF): FORCE
	@echo '$(FULLCOMMIT)' | cmp -s - $@ || echo '$(FULLCOMMIT)' > $@

$(TARBALL): $(TARBALL_REF)
	@echo "==> Creating $@ from $(GIT_REF)"
	git -C "$(REPOROOT)" archive \
	    --prefix=$(NAME)-$(VERSION)/ \
	    $(GIT_REF) \
	| gzip -9 > $@
	chmod 0644 $@

vendor: $(VENDOR_TARBALL)

$(VENDOR_TARBALL) $(SYSTEM_CRATES) &: $(REPOROOT)/Cargo.lock $(REPOROOT)/Cargo.toml
	@echo "==> Creating $(VENDOR_TARBALL) — filtering and vendoring for Linux platforms"
	@if grep -qE '^[[:space:]]*[a-z0-9_-]+[[:space:]]*=[[:space:]]*\{[[:space:]]*path[[:space:]]*=[[:space:]]*"\.\./' "$(REPOROOT)/Cargo.toml"; then \
	    echo "==> ERROR: Cargo.toml patches a crate outside the repository:" >&2; \
	    grep -nE '^[[:space:]]*[a-z0-9_-]+[[:space:]]*=[[:space:]]*\{[[:space:]]*path[[:space:]]*=[[:space:]]*"\.\./' "$(REPOROOT)/Cargo.toml" >&2; \
	    exit 1; \
	fi
	cd "$(REPOROOT)" && cargo vendor-filterer \
	    --platform='*-unknown-linux-gnu' \
	    --tier=2 \
	    --all-features \
	    --exclude-crate-path='*#tests' \
	    --exclude-crate-path='*#benches' \
	    --versioned-dirs \
	    vendor >/dev/null
	@find "$(REPOROOT)/vendor" -name '*.profraw' -delete
	@find "$(REPOROOT)/vendor" -name '.cargo-checksum.json' \
	    -exec python3 -c "import json,sys;[open(p,'w').write(json.dumps(dict(d,files={k:v for k,v in d['files'].items() if not k.endswith('.profraw')}),separators=(',',':'))) for p in sys.argv[1:] for d in [json.load(open(p))]]" {} +
	bash "$(FILTERVENDOR)" "$(REPOROOT)/vendor" "$(CURDIR)/$(SYSTEM_CRATES)"
	tar -czf "$(CURDIR)/$@" \
	    -C "$(REPOROOT)" vendor/ Cargo.lock
	rm -rf "$(REPOROOT)/vendor"
	@echo "==> $@ ready"

$(SPEC_OUT): $(SPEC_IN) $(TARBALL_REF)
	@echo "==> Generating $@ from $(SPEC_IN)"
	sed \
	    -e "s/^%global snapdate[[:space:]].*/%global snapdate    $(SNAPDATE)/" \
	    -e "s/^%global snapcommit[[:space:]].*/%global snapcommit  $(SNAPCOMMIT)/" \
	    -e "s/^Version:[[:space:]].*/Version:        $(VERSION)/" \
	    "$(SPEC_IN)" > "$@"
	chmod 0644 "$@"

spec: $(SPEC_OUT)
.INTERMEDIATE: $(SPEC_OUT)

srpm: $(SRPM)

$(SRPM): $(SPEC_OUT) $(TARBALL) $(VENDOR_TARBALL) $(SYSTEM_CRATES) \
         $(addprefix $(REPOROOT)/contrib/,$(EXTRA_SOURCES))
	@echo "==> Building SRPM $@"
	cp -f $(addprefix "$(REPOROOT)/contrib/",$(EXTRA_SOURCES)) .
	rpmbuild -bs \
	    --define "_topdir    $(CURDIR)" \
	    --define "_sourcedir $(CURDIR)" \
	    --define "_specdir   $(CURDIR)" \
	    --define "_srcrpmdir $(CURDIR)" \
	    --define "_tmppath   /tmp" \
	    "$(SPEC_OUT)"
	rm -f $(EXTRA_SOURCES)
	@echo "==> To skip tests:          rpmbuild -bs --without check ..."
	@echo "==> To skip NetworkManager: rpmbuild -bs --without nm ..."
	@echo "==> To skip SELinux:        rpmbuild -bs --without selinux ..."

mock: $(SRPM)
	@echo "==> Rebuilding $(SRPM) in mock ($(MOCK_CONFIG))"
	mock -r "$(MOCK_CONFIG)" --addrepo "$(RUST_DEPS_REPO)" --rebuild "$(SRPM)"

lint: spec
	rpmlint "$(SPEC_OUT)"

check-deps:
	bash "$(CHECKDEPS)" "$(REPOROOT)/Cargo.lock"

copr-build: $(SRPM)
	@if [ -z "$(COPR)" ]; then echo "ERROR: COPR=owner/project is required"; exit 1; fi
	copr-cli build --nowait "$(COPR)" "$(SRPM)"

clean:
	rm -f $(TARBALL) $(TARBALL_REF) $(VENDOR_TARBALL) $(SPEC_OUT) $(EXTRA_SOURCES) \
	    $(NAME)-$(VERSION)-*.src.rpm
	rm -rf $(NAME)-$(VERSION)

FORCE:
