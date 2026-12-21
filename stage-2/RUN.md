# Run Exposure Stage 2

Build:

```sh
docker build -t exposure-stage2 stage-2
```

Start with persistent state and no runtime network:

```sh
docker run --rm --network none -p 18080:8080 -e PORT=8080 -v exposure-stage2-data:/data exposure-stage2
```
