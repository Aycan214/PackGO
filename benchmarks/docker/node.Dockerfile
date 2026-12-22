FROM node:24-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates git >/dev/null && rm -rf /var/lib/apt/lists/*
WORKDIR /tools
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY guard.cjs patch.sh /tools/
RUN sh /tools/patch.sh
ENV PATH=/tools/node_modules/.bin:$PATH
