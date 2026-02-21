# Generate the ECDSA P-384 private key
openssl ecparam -name secp384r1 -genkey -noout -out rogue_key.pem

# Create a self-signed DER certificate using that key
openssl req -new -x509 -key rogue_key.pem -out rogue_vlek.der -outform DER -days 365 -subj "/CN=Fake AMD Root of Trust"
