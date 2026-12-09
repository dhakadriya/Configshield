# Deliberately MISCONFIGURED website (plain HTTP, no security headers, exposed .git and .env).
FROM nginx:1.25-alpine
RUN mkdir -p /usr/share/nginx/html/.git && echo 'ref: refs/heads/main' > /usr/share/nginx/html/.git/HEAD \
 && echo 'DB_PASSWORD=supersecret' > /usr/share/nginx/html/.env \
 && echo '<h1>Vulnerable lab site</h1>' > /usr/share/nginx/html/index.html
COPY nginx.conf /etc/nginx/conf.d/default.conf
