# Build Stage
FROM node:22-alpine as build
WORKDIR /app

# Install git to allow branch detection
RUN apk add --no-cache git

COPY package*.json ./
COPY tailwind.config.js ./
COPY postcss.config.js ./
COPY scripts/ scripts/
RUN npm install

COPY public/ public/
COPY src/ src/
COPY .git/ .git/

# Configure git to trust the directory (fixes dubious ownership in Docker)
RUN git config --global --add safe.directory /app

# Build the app (this triggers prebuild which runs capture-git-info.js)
RUN npm run build && rm -rf .git

# Production Stage
FROM node:22-alpine
WORKDIR /app

# Copy fonts first, then install them
COPY fonts/ ./fonts

# Install fonts for SVG text rendering in preview images
# Atkinson Hyperlegible font for improved accessibility (used in preview generation)
# Fonts are embedded in the project for reliability (see fonts/OFL.txt for licensing)
RUN apk add --no-cache fontconfig \
    && mkdir -p /usr/share/fonts/truetype/atkinson-hyperlegible \
    && cp ./fonts/*.ttf /usr/share/fonts/truetype/atkinson-hyperlegible/ \
    && fc-cache -f /usr/share/fonts/

COPY --from=build /app/build ./build
COPY --from=build /app/src/active-branch.json ./active-branch.json
COPY package*.json ./
RUN npm install --production
COPY server.js .
COPY matrix-url.js .
COPY short-code.js .
COPY email-validation.js .
COPY database.json .
COPY migrations/ ./migrations/

# Create dirs for volumes
RUN mkdir data
RUN mkdir uploads

EXPOSE 3000
CMD ["node", "server.js"]
