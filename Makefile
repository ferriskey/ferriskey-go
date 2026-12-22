FERRISKEY_VERSION := 0.12.1
OAPI_CODEGEN := github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0
COMPOSE := FERRISKEY_VERSION=$(FERRISKEY_VERSION) docker compose -p ferriskey-go-integration -f integration/compose.yaml

.PHONY: spec generate check example test-integration

spec:
	docker run --rm ghcr.io/ferriskey/ferriskey-api:$(FERRISKEY_VERSION) gen-api > api/openapi.json.tmp
	mv api/openapi.json.tmp api/openapi.json

generate:
	go run $(OAPI_CODEGEN) -config api/config.yaml api/openapi.json

check:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go vet -tags integration ./...
	go test -race -count=1 ./...

example:
	$(COMPOSE) up -d
	@trap : INT TERM; settings=$$(go run ./examples/backend/setup) && eval "$$settings" && go run ./examples/backend; status=$$?; $(COMPOSE) stop -t 1; exit $$status

test-integration:
	$(COMPOSE) up -d
	go test -tags integration -count=1 ./integration/... ./examples/...; status=$$?; $(COMPOSE) stop -t 1; exit $$status
