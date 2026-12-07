test:
	npm test

check:
	npx tsc --noEmit

scan:
	./bin/mcp-audit scan --servers

panel:
	./bin/mcp-audit panel

build:
	npm run build

.PHONY: test check scan panel build
