# Aegis SOC dashboard — Vite build, served as static files by nginx.
#   docker build -f ui/Dockerfile -t aegis-ui ./ui   (build context: ui/)
FROM node:26-alpine AS build
# Security floor: Node below 26.15.1 carries CVE-2026-143945 (critical memory
# corruption in JSON.parse). node:26-alpine tracks the newest 26.x; this step
# stops a stale cached base image from building silently. Only the build stage
# runs Node (the shipped image is nginx). Checked by tests/test_ui_node_floor.py.
ARG NODE_MIN=26.15.1
RUN node -e "const v=s=>s.split('.').map(Number),[a,b,c]=v(process.versions.node),[x,y,z]=v(process.env.NODE_MIN);if(a<x||(a===x&&(b<y||(b===y&&c<z)))){console.error('Node '+process.versions.node+' < '+process.env.NODE_MIN+' (CVE-2026-143945). Refresh the base image: docker build --pull');process.exit(1)}"
WORKDIR /app
COPY package*.json ./
RUN npm ci || npm install
COPY . .
# The browser talks to the SOC API directly; baked in at build time.
ARG VITE_API_URL=http://localhost:8000
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

# nginx stable branch (1.30.x). 1.27 was a mainline branch that stopped getting
# fixes and image rebuilds once 1.28 went stable; the minor tag keeps picking up
# 1.30 patch releases.
FROM nginx:1.30-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
# Not root: for that nginx needs a port above 1023 and places it may write to for its pid and its cache.
RUN sed -i 's,^pid .*,pid /tmp/nginx.pid;,; /^user /d' /etc/nginx/nginx.conf && chown nginx:nginx /var/cache/nginx
USER nginx
EXPOSE 8080
