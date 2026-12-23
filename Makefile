.PHONY: up down restart build logs ps clean test

COMPOSE := $(shell command -v podman-compose 2>/dev/null || echo "podman compose")

build:
	$(COMPOSE) -f compose.yaml build

up:
	$(COMPOSE) -f compose.yaml down
	$(COMPOSE) -f compose.yaml up -d --build
	@echo ""
	@echo "OSINT Commander Cockpit -> http://localhost:$${DASHBOARD_PORT:-8080}"

down:
	$(COMPOSE) -f compose.yaml down

restart:
	$(COMPOSE) -f compose.yaml down
	$(COMPOSE) -f compose.yaml up -d --build

logs:
	$(COMPOSE) -f compose.yaml logs -f

ps:
	$(COMPOSE) -f compose.yaml ps

clean:
	$(COMPOSE) -f compose.yaml down -v

test:
	curl -sf http://localhost:$${DASHBOARD_PORT:-8080}/api/health | python3 -m json.tool
