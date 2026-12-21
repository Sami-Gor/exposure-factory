# Run Exposure Stage 1

Build:

```sh
docker build -t exposure-stage1 .
```

Start with persistent state:

```sh
docker run --rm -p 18080:8080 -e PORT=8080 -v exposure-stage1-data:/data exposure-stage1
```
