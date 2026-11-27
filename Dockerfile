# Key Orchestrator - the page and the contact box in one image. Node.js, no npm dependencies at run time.
# TLS, rate limits and request logs belong to the front (nginx, haproxy...): the container answers plain HTTP.

# Stage 1: build the page into four files (build.sh; esbuild is fetched here and stays in this stage).
FROM node:24-alpine AS page
WORKDIR /src
COPY build.sh ./
COPY app/ app/
COPY core/ core/
COPY vendor/ vendor/
RUN sh build.sh

# Stage 2: the server and the four files, nothing else.
FROM node:24-alpine
WORKDIR /app
COPY server/ server/
COPY --from=page /src/dist/ dist/
ENV KO_HOST=0.0.0.0 KO_PORT=8090 NODE_ENV=production
USER node
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1:8090/healthz || exit 1
CMD ["node", "server/server.mjs"]
