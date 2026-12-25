.PHONY: test build e2e all update-vulns
all: test build e2e
test:
	go vet ./...
	go test -race -count=1 ./...
build:
	./scripts/build.sh
e2e:
	./scripts/e2e.sh
# Check the curated vulnerability table against OSV (dry run). Write: make update-vulns ARGS=--write
update-vulns:
	python3 scripts/update-vulns.py --check $(ARGS)
