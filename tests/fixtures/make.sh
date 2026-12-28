#!/bin/sh
# Throwaway P-256 certificates for loopback (127.0.0.1) TLS tests.
# Root key is deleted immediately after signing so nothing can reuse it.
set -eu
days=36500

openssl ecparam -name prime256v1 -genkey -noout -out test-root.key.pem
cat > test-root.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = barehttp test root
[x]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical,permitted;IP:127.0.0.1/255.255.255.255
EOF
openssl req -x509 -new -key test-root.key.pem -config test-root.cnf -extensions x \
    -days "$days" -sha256 -outform DER -out test-root.der

openssl ecparam -name prime256v1 -genkey -noout -out test-leaf.ec.pem
openssl pkcs8 -topk8 -nocrypt -in test-leaf.ec.pem -outform DER -out test-leaf.key.der
cat > test-leaf.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = barehttp test leaf
[x]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
EOF
openssl req -new -key test-leaf.ec.pem -config test-leaf.cnf -out test-leaf.csr
openssl x509 -req -in test-leaf.csr -CA test-root.der -CAform DER -CAkey test-root.key.pem \
    -set_serial 1 -days "$days" -sha256 -extfile test-leaf.cnf -extensions x \
    -outform DER -out test-leaf.der

rm -f test-root.key.pem test-root.cnf test-leaf.ec.pem test-leaf.cnf test-leaf.csr
