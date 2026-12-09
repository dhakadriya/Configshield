# Hardened website: HTTPS only (TLS 1.2/1.3), HTTP->HTTPS redirect, security headers, secure cookies.
# Uses a self-signed certificate, so the "trusted certificate" check fails by design in the lab.
FROM nginx:1.25-alpine
RUN apk add --no-cache openssl && mkdir -p /etc/nginx/tls \
 && openssl req -x509 -nodes -newkey rsa:2048 -days 365 -subj "/CN=localhost" \
      -keyout /etc/nginx/tls/key.pem -out /etc/nginx/tls/cert.pem \
 && echo '<h1>Hardened lab site</h1>' > /usr/share/nginx/html/index.html
COPY nginx.conf /etc/nginx/conf.d/default.conf
