import { pbkdf2Sync, timingSafeEqual } from 'node:crypto'
import bcrypt from 'bcryptjs'

/**
 * Verification of password hashes imported from other identity systems.
 * Supported formats:
 * - bcrypt: $2a$, $2b$, $2y$ (Zitadel, Authelia, Keycloak exports, etc.)
 * - ASP.NET Core Identity v2/v3: base64 starting with 0x00 / 0x01 (Kavita, other .NET apps)
 *
 * A user merged from several systems may keep one hash per line; any of them is accepted.
 * Imported hashes are replaced with argon2id after the first successful login.
 */

const BCRYPT = /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/
const ASPNET_PRF = ['sha1', 'sha256', 'sha512'] as const

function isSingleLegacyHash(hash: string): boolean {
  return BCRYPT.test(hash) || aspNetIdentityParams(hash) !== null
}

export function isLegacyPasswordHash(hash: string): boolean {
  return hash.split('\n').every(isSingleLegacyHash)
}

export async function verifyLegacyPasswordHash(hash: string, password: string): Promise<boolean> {
  for (const single of hash.split('\n')) {
    if (await verifySingleLegacyHash(single, password)) {
      return true
    }
  }
  return false
}

async function verifySingleLegacyHash(hash: string, password: string): Promise<boolean> {
  if (BCRYPT.test(hash)) {
    return bcrypt.compare(password, hash)
  }

  const params = aspNetIdentityParams(hash)
  if (!params) {
    return false
  }
  const derived = pbkdf2Sync(password, params.salt, params.iterations, params.subkey.length, params.digest)
  return timingSafeEqual(derived, params.subkey)
}

function aspNetIdentityParams(hash: string) {
  if (!BASE64.test(hash)) {
    return null
  }
  const raw = Buffer.from(hash, 'base64')

  // v2: 0x00 | salt(16) | subkey(32), PBKDF2-HMAC-SHA1 with 1000 iterations
  if (raw[0] === 0x00 && raw.length === 49) {
    return { digest: 'sha1', iterations: 1000, salt: raw.subarray(1, 17), subkey: raw.subarray(17) }
  }

  // v3: 0x01 | prf(u32) | iterations(u32) | saltLength(u32) | salt | subkey
  if (raw[0] === 0x01 && raw.length > 13) {
    const digest = ASPNET_PRF[raw.readUInt32BE(1)]
    const iterations = raw.readUInt32BE(5)
    const saltLength = raw.readUInt32BE(9)
    // Same limits as ASP.NET: salt and subkey of at least 128 bits
    if (!digest || !iterations || saltLength < 16 || raw.length < 13 + saltLength + 16) {
      return null
    }
    return {
      digest,
      iterations,
      salt: raw.subarray(13, 13 + saltLength),
      subkey: raw.subarray(13 + saltLength),
    }
  }

  return null
}
