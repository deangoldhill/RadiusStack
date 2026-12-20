# Keep the supported LTS major; refresh the latest security-patched 24.x base at each verified build.
FROM node:24-alpine
RUN apk add --no-cache docker-cli openssl tzdata
# A directory bind cannot replace this regular-file target. No secret is baked in.
RUN mkdir -p /run && touch /run/radiusstack-backup.env && chmod 0000 /run/radiusstack-backup.env
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
EXPOSE 3000
CMD ["npm", "start"]