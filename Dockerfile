# VulnLab - container untuk lab terisolasi.
# PERINGATAN: image ini sengaja rentan. Jalankan hanya di jaringan lab/terisolasi.
FROM node:22-alpine

WORKDIR /app
COPY . .

EXPOSE 3000
ENV HOST=0.0.0.0
ENV PORT=3000

CMD ["node", "server.js"]
