# HTTP Signature Validator (RFC 9421)

This project implements an HTTP signature validation server according to RFC 9421 using Node.js and the JOSE library.

## Installation

```bash
npm install
```

## Starting

```bash
npm start
# or for development
npm run dev
```

## Configuration

Modify the `jwk.json` file with your JWK public keys.

## Endpoints

- `GET /api/test` - Test endpoint without signature
- `ALL /api/protected/*` - Protected endpoints requiring a valid signature

## Expected signature format

Required headers:
- `Signature`: contains the signatures
- `Signature-Input`: contains signature metadata

Example:
```
Signature: sig1=:signature_base64:
Signature-Input: sig1=("@method" "@target-uri" "host" "date");keyid="example-key-1"
```
