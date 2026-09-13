FROM node:20-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .

ENV NEXT_PUBLIC_API_BASE=http://localhost:8000
RUN npm run build

EXPOSE 3000

CMD ["npm", "run", "start"]