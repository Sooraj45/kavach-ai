FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev
FROM node:24-bookworm-slim
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY server.mjs engine.mjs schema.sql ./
RUN mkdir /data && chown node:node /data
ENV HOST=0.0.0.0 PORT=8787 DB_PATH=/data/kavach.sqlite NODE_ENV=production
USER node
EXPOSE 8787
CMD ["node","server.mjs"]
