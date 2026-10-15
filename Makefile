GO ?= go
DESTDIR ?=

.PHONY: build install
build:
	$(GO) build -trimpath -o sady ./cmd/sady

# Run as root for a live install. DESTDIR stages the same layout for packaging.
# Account creation and service activation are explicit runbook steps.
install:
	test -x sady
	install -d -m 0755 "$(DESTDIR)/usr/local/bin" "$(DESTDIR)/usr/local/lib/systemd/system" "$(DESTDIR)/usr/local/share/doc/sady"
	install -d -m 0750 "$(DESTDIR)/etc/sady"
	install -m 0755 sady "$(DESTDIR)/usr/local/bin/sady"
	install -m 0644 packaging/systemd/sady.service "$(DESTDIR)/usr/local/lib/systemd/system/sady.service"
	install -m 0644 docs/operations.md docs/daemon.md "$(DESTDIR)/usr/local/share/doc/sady/"
	install -m 0644 examples/daemon-service.yaml "$(DESTDIR)/usr/local/share/doc/sady/daemon-service.yaml"
	test -e "$(DESTDIR)/etc/sady/daemon.yaml" || install -m 0600 examples/daemon-service.yaml "$(DESTDIR)/etc/sady/daemon.yaml"
