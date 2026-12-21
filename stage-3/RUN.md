# Run Exposure Stage 3

Build:

```sh
docker build -t exposure-stage3 stage-3
```

Start the locally accessible service with persistent state:

```sh
docker run --rm -p 18080:8080 -e PORT=8080 -v exposure-stage3-data:/data exposure-stage3
```

The service makes no outbound network requests. Docker cannot publish host ports for a
container on `--network none`. To verify the service itself with all container networking
disabled, start it separately and query its loopback health endpoint from inside:

```sh
docker run -d --name exposure-stage3-offline --network none -e PORT=8080 -v exposure-stage3-offline-data:/data exposure-stage3
docker exec exposure-stage3-offline python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=3).status)'
docker rm -f exposure-stage3-offline
```

State is stored in `/data/exposure.sqlite3`. An abrupt restart of the container (`docker
kill` then `docker start`, or a new container on the same `-v` volume) preserves releases
including `requires`, exposure interval history, idempotent response bytes, plans, freezes
and the persisted `as_of` floor. `GET /health` returns `200` once the service is ready.
