# Multi-Agent AI Defender Scaffold

This scaffold provides a minimal backend and frontend for the Multi-Agent AI Defender along with container orchestration for local development.

## Components

- `defender/backend`: FastAPI service exposing health, version, and agent status endpoints.
- `defender/ui`: React + Vite single-page app that displays agent status and placeholder alerts.
- `defender/data`: Persistent storage location for the SQLite defender metadata database (`defender.db`).
- `docker-compose.defender.yml`: Docker Compose stack for the defender services, Redis, and data volume wiring.

## Running with Docker Compose

### Standard Build (Local)

```bash
docker-compose -f docker-compose.defender.yml up --build
```

### Using Docker Offload (Cloud Build)

Docker Offload allows you to build images in the cloud instead of locally, reducing local resource usage:

```bash
# Enable BuildKit and use offload
DOCKER_BUILDKIT=1 COMPOSE_DOCKER_CLI_BUILD=1 docker-compose -f docker-compose.defender.yml build --offload

# Then start the services
docker-compose -f docker-compose.defender.yml up
```

Or build and start in one command:

```bash
DOCKER_BUILDKIT=1 COMPOSE_DOCKER_CLI_BUILD=1 docker-compose -f docker-compose.defender.yml up --build --offload
```

The backend will be reachable at `http://localhost:9000`, and the web UI will be served at `http://localhost:9001`.

## Environment Configuration

The backend reads configuration from environment variables with the following defaults:

- `DEFENDER_HOST=0.0.0.0`
- `DEFENDER_PORT=9000`
- `REDIS_URL=redis://redis:6379/0`

These values can be overridden in the Docker Compose file or by exporting them prior to starting the stack.


