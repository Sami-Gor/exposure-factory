# Run Exposure Stage 2

Build:

```sh
docker build -t exposure-stage2 stage-2
```

Start the locally accessible service with persistent state:

```sh
docker run --rm -p 18080:8080 -e PORT=8080 -v exposure-stage2-data:/data exposure-stage2
```

The service makes no outbound network requests. Docker cannot publish host ports for a
container on `--network none`. To verify the service itself with all container networking
disabled, start it separately and query its loopback health endpoint from inside:

```sh
docker run -d --name exposure-stage2-offline --network none -e PORT=8080 -v exposure-stage2-offline-data:/data exposure-stage2
docker exec exposure-stage2-offline python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=3).status)'
docker rm -f exposure-stage2-offline
```
