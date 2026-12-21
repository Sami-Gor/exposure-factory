# Run Exposure Stage 4

Build:

```sh
docker build -t exposure-stage4 stage-4
```

Start the locally accessible service with persistent state:

```sh
docker run --rm -p 18080:8080 -e PORT=8080 -v exposure-stage4-data:/data exposure-stage4
```

The service makes no outbound network requests. Docker cannot publish host ports for a
container on `--network none`. To verify the service itself with all container networking
disabled, start it separately and query its loopback health endpoint from inside:

```sh
docker run -d --name exposure-stage4-offline --network none -e PORT=8080 -v exposure-stage4-offline-data:/data exposure-stage4
docker exec exposure-stage4-offline python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=3).status)'
docker rm -f exposure-stage4-offline
```

State is stored in `/data/exposure.sqlite3`. An abrupt restart of the container (`docker
kill` then `docker start`, or a new container on the same `-v` volume) preserves releases
including `requires`, advisory amendments/withdrawals and exploit events, scan and change
events, exposure interval history, acceptances, request sequence/log state, idempotent
response bytes, plans, freezes and the persisted `as_of`/`scan`/`known` floors. `GET
/health` returns `200` once the service is ready.
