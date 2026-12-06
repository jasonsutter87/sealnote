# sealnote: zero runtime dependencies, so the image is just Node + a few files.
FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    SEALNOTE_DATA=/data
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8787/healthz || exit 1
CMD ["node", "--no-warnings", "server.js"]
