import { createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'

const [der, compact] = readFileSync(0, 'utf8').trim().split('\n')
const key = createPublicKey({ key: Buffer.from(der, 'base64'), format: 'der', type: 'spki' })
const parts = compact.split('.')
if (parts.length !== 3) throw new Error('expected compact JWS')
const [header, claims, signature] = parts
if (key.asymmetricKeyType !== 'ed25519') throw new Error('expected Ed25519')
if (!verify(null, Buffer.from(header + '.' + claims), key, Buffer.from(signature, 'base64url'))) {
  process.exit(3)
}

const { publicKey, privateKey } = generateKeyPairSync('ed25519')
const input = Buffer.from('{"typ":"application/at+jwt","alg":"Ed25519"}').toString('base64url') + '.' + claims
console.log(publicKey.export({ format: 'der', type: 'spki' }).toString('base64'))
console.log(input + '.' + sign(null, Buffer.from(input), privateKey).toString('base64url'))
