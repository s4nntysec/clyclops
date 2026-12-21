.PHONY: build build-web test test-go test-web lint-go dev-web docker-build docker-up

build-web:
	cd web && npm ci && npm run build && touch out/.gitkeep   # keeps the Go embed directory non-empty

build: build-web
	go build -o bin/cyclops ./cmd/cyclops

test-go:
	go test ./... -count=1

# Storage integration tests need a THROWAWAY database whose name contains "test"
# (they drop the public schema): CYCLOPS_TEST_DB_URL=postgres://.../cyclops_test
# With that variable set run `go test -p 1 ./...`: packages would otherwise wipe the same schema in parallel.
test-web:
	cd web && npm run typecheck && npm run test:reducers && npm run test:i18n

test: test-go test-web

lint-go:
	go vet ./...

dev-web:
	cd web && npm run dev

docker-build:
	docker build -t cyclops:dev .

# Needs a .env file (see .env.example): secrets have no defaults on purpose.
docker-up:
	docker compose up -d --build
