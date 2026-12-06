# Small Node.js application (standard library only). The base is the version pinned in scripts/digests.lock.
ARG BASE
FROM ${BASE}
COPY app.js /app/app.js
CMD ["node", "/app/app.js"]