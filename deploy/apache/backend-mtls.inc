# Merge within TLS VirtualHost: replace existing ProxyPass/ProxyPassReverse.
# Apache machine certificate PEM contains client cert + unencrypted supported key.
SSLProxyEngine On
SSLProxyVerify require
SSLProxyCheckPeerName On
SSLProxyCACertificateFile /etc/apache2/emtp/backend-ca.pem
SSLProxyProtocol -all +TLSv1.3
SSLProxyMachineCertificateFile /etc/apache2/emtp/proxy-machine.pem
ProxyPass / https://emtp-backend.internal:8443/ connectiontimeout=3 timeout=25
ProxyPassReverse / https://emtp-backend.internal:8443/
