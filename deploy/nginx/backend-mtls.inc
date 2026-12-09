# Merge into emtp-upstream.inc (replace HTTP proxy_pass, do not duplicate it).
# Requires EMTP CLI backend-client-ca and backend-client-name.
proxy_pass https://127.0.0.1:8443;
proxy_ssl_server_name on;
proxy_ssl_name emtp-backend.internal;
proxy_ssl_verify on;
proxy_ssl_verify_depth 3;
proxy_ssl_trusted_certificate /etc/nginx/emtp/backend-ca.pem;
proxy_ssl_protocols TLSv1.3;
proxy_ssl_certificate /etc/nginx/emtp/proxy-client.pem;
proxy_ssl_certificate_key /etc/nginx/emtp/proxy-client.key;
