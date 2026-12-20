// Refresh with Node.js 24.22+ from the repository root:
// node pkg/testdata/node/generate.mjs
// Each run generates new test keys and saves only public material.
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
const hash = value => createHash('sha256').update(value).digest('base64url')
const now = 1800000000

function compact(key, header, payload) {
  const input = encode(header) + '.' + encode(payload)
  return input + '.' + sign(null, Buffer.from(input), key).toString('base64url')
}

function keyPair(alg) {
  const { publicKey, privateKey } = generateKeyPairSync(alg.toLowerCase())
  const raw = publicKey.export({ format: 'raw-public' }).toString('base64url')
  // Required members in RFC 7638 lexicographic order.
  const jwk = alg === 'Ed25519'
    ? { crv: alg, kty: 'OKP', x: raw }
    : { alg, kty: 'AKP', pub: raw }
  return { privateKey, jwk }
}

const vectors = []
for (const alg of ['Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  const issuer = keyPair(alg)
  const { privateKey, jwk } = keyPair(alg)
  const thumbprint = hash(JSON.stringify(jwk))
  const jwt = compact(issuer.privateKey, { alg, typ: 'JWT' }, {
    iss: 'https://issuer.example', aud: ['orders', 'billing'], sub: 'alice',
    iat: now, exp: now + 300, cnf: { jkt: thumbprint },
  })
  const proof = compact(privateKey, { alg, typ: 'dpop+jwt', jwk }, {
    jti: 'proof-' + alg, htm: 'GET', htu: 'https://api.example/orders',
    iat: now, ath: hash(jwt), nonce: 'example-nonce',
  })
  vectors.push({ alg, jwk: issuer.jwk, thumbprint, jwt, proof })
}
writeFileSync(new URL('vectors.json', import.meta.url), JSON.stringify(vectors, null, 2) + '\n')
