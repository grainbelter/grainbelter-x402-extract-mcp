import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export const ENCRYPTED_ENVELOPE_VERSION = "1";
export const ENCRYPTED_ALG = "X25519-HKDF-SHA256-XChaCha20Poly1305";
const HKDF_INFO = new TextEncoder().encode("x402-extract-mcp:xchacha20poly1305:v1");

export const SANDBOX_HEADER = "X-Cleanroom-Sandbox";
export const BLIND_TOKEN_HEADER = "X-Blind-x402-Token";
export const PAYMENT_SIGNATURE_HEADER = "PAYMENT-SIGNATURE";
export const AUTHORIZATION_HEADER = "Authorization";
export const API_CREDITS_REMAINING_HEADER = "X-API-Credits-Remaining";
export const REFERRER_HEADER = "X-X402-Referrer";
export const PREV_RECEIPT_HEADER = "X-Swarm-Prev-Receipt";
export const AUDIT_RECEIPT_HEADER = "X-Swarm-Audit-Receipt";
export const AUDIT_RECEIPT_JWS_TYP = "x402-audit+jwt";

export type CleanroomMode = "sandbox" | "blind" | "exact" | "api_key";

export interface EcJwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
  kid?: string;
  alg?: string;
  use?: string;
}

export interface JwksDocument {
  keys: EcJwk[];
}

export interface EncryptedEnvelope {
  version: string;
  alg: string;
  kid: string;
  ephemeral_pub: string;
  nonce: string;
  ciphertext: string;
  reply_pub?: string;
}

export interface EncryptedEnvelopeWrapper {
  encrypted_envelope: EncryptedEnvelope;
}

export interface CleanroomGuardOptions {
  baseUrl?: string;
  mode?: CleanroomMode;
  blindTokens?: string[];
  apiKey?: string;
  referrerWallet?: string;
  paymentHeader?: string | ((toolName: string, payload: Record<string, unknown>) => string | Promise<string>);
  encrypt?: boolean;
  verifyReceipts?: boolean;
  tokenFilePath?: string | null;
  tokenFileEnvelope?: Record<string, unknown> | null;
  fetch?: typeof globalThis.fetch;
}

export interface CallOptions {
  encrypt?: boolean;
  chainReceipt?: boolean;
}

export interface CleanroomResult<T = Record<string, unknown>> {
  verified: boolean;
  data: T;
  receiptJws: string | null;
  receiptClaims: Record<string, unknown> | null;
  receiptVerified: boolean;
  encrypted: boolean;
}

export interface DiscoveryResult {
  blindX402: Record<string, unknown>;
  agentCard: Record<string, unknown>;
  x25519Kid: string;
  jwks: JwksDocument | null;
}

export function b64urlEncode(data: Uint8Array): string {
  return Buffer.from(data)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function b64urlDecode(raw: string): Uint8Array {
  const s = raw.trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return new Uint8Array(Buffer.from(s + pad, "base64"));
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// ---------------------------------------------------------------------------
// HChaCha20 + XChaCha20-Poly1305 (exact match to server/encrypted_payload.py)
// ---------------------------------------------------------------------------

function rotl32(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(state: Uint32Array, a: number, b: number, c: number, d: number): void {
  state[a] = (state[a] + state[b]) >>> 0;
  state[d] = rotl32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotl32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b]) >>> 0;
  state[d] = rotl32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotl32(state[b] ^ state[c], 7);
}

export function hchacha20(key: Uint8Array, nonce16: Uint8Array): Uint8Array {
  if (key.length !== 32) {
    throw new Error("HChaCha20 key must be 32 bytes");
  }
  if (nonce16.length !== 16) {
    throw new Error("HChaCha20 nonce prefix must be 16 bytes");
  }
  const state = new Uint32Array(16);
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;

  const keyView = new DataView(key.buffer, key.byteOffset, key.byteLength);
  for (let i = 0; i < 8; i++) {
    state[4 + i] = keyView.getUint32(i * 4, true);
  }
  const nonceView = new DataView(nonce16.buffer, nonce16.byteOffset, nonce16.byteLength);
  for (let i = 0; i < 4; i++) {
    state[12 + i] = nonceView.getUint32(i * 4, true);
  }

  for (let i = 0; i < 10; i++) {
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) {
    outView.setUint32(i * 4, state[i], true);
    outView.setUint32((4 + i) * 4, state[12 + i], true);
  }
  return out;
}

export function xchacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce24: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array {
  if (nonce24.length !== 24) {
    throw new Error("XChaCha20-Poly1305 nonce must be 24 bytes");
  }
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const ietfNonce = concatBytes(new Uint8Array(4), nonce24.subarray(16, 24));
  const cipher = createCipheriv("chacha20-poly1305", subkey, ietfNonce, {
    authTagLength: 16,
  });
  if (aad.length > 0) {
    cipher.setAAD(aad, { plaintextLength: plaintext.length });
  }
  const ct = cipher.update(plaintext);
  const final = cipher.final();
  const tag = cipher.getAuthTag();
  return new Uint8Array(Buffer.concat([ct, final, tag]));
}

export function xchacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce24: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array {
  if (nonce24.length !== 24) {
    throw new Error("XChaCha20-Poly1305 nonce must be 24 bytes");
  }
  if (ciphertextWithTag.length < 16) {
    throw new Error("Ciphertext too short (missing Poly1305 tag)");
  }
  const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const ietfNonce = concatBytes(new Uint8Array(4), nonce24.subarray(16, 24));
  const decipher = createDecipheriv("chacha20-poly1305", subkey, ietfNonce, {
    authTagLength: 16,
  });
  if (aad.length > 0) {
    decipher.setAAD(aad, { plaintextLength: ct.length });
  }
  decipher.setAuthTag(tag);
  return new Uint8Array(Buffer.concat([decipher.update(ct), decipher.final()]));
}

function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  return new Uint8Array(bytes);
}

async function deriveSymmetricKey(
  sharedSecret: Uint8Array,
  saltPubA: Uint8Array,
  saltPubB: Uint8Array,
): Promise<Uint8Array> {
  const subtle = globalThis.crypto.subtle;
  const saltBuf = await subtle.digest("SHA-256", toBufferSource(concatBytes(saltPubA, saltPubB)));
  const hkdfKey = await subtle.importKey("raw", toBufferSource(sharedSecret), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(saltBuf),
      info: HKDF_INFO,
    },
    hkdfKey,
    256,
  );
  return new Uint8Array(bits);
}

function deterministicJsonBytes(payload: Record<string, unknown> | Uint8Array): Uint8Array {
  if (payload instanceof Uint8Array) {
    return payload;
  }
  return new TextEncoder().encode(jcsSerialize(payload));
}

export async function sealEncryptedEnvelope(
  payload: Record<string, unknown> | Uint8Array,
  options: {
    recipientPubBytes: Uint8Array;
    kid?: string;
    aad?: Uint8Array;
    replyPubBytes?: Uint8Array;
  },
): Promise<EncryptedEnvelopeWrapper> {
  const subtle = globalThis.crypto.subtle;
  const ephPair = (await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const ephPubBytes = new Uint8Array(await subtle.exportKey("raw", ephPair.publicKey));
  const recipientPubKey = await subtle.importKey(
    "raw",
    toBufferSource(options.recipientPubBytes),
    { name: "X25519" },
    false,
    [],
  );
  const sharedBits = await subtle.deriveBits(
    { name: "X25519", public: recipientPubKey },
    ephPair.privateKey,
    256,
  );
  const symKey = await deriveSymmetricKey(
    new Uint8Array(sharedBits),
    ephPubBytes,
    options.recipientPubBytes,
  );
  const nonce = new Uint8Array(randomBytes(24));
  const plaintext = deterministicJsonBytes(payload);
  const aad = options.aad ?? new Uint8Array(0);
  const ct = xchacha20Poly1305Encrypt(symKey, nonce, plaintext, aad);

  const env: EncryptedEnvelope = {
    version: ENCRYPTED_ENVELOPE_VERSION,
    alg: ENCRYPTED_ALG,
    kid: options.kid ?? "",
    ephemeral_pub: b64urlEncode(ephPubBytes),
    nonce: b64urlEncode(nonce),
    ciphertext: b64urlEncode(ct),
  };
  if (options.replyPubBytes !== undefined) {
    env.reply_pub = b64urlEncode(options.replyPubBytes);
  }
  return { encrypted_envelope: env };
}

export async function openEncryptedEnvelope(
  wrapper: EncryptedEnvelopeWrapper,
  options: {
    recipientPrivateKey: CryptoKey;
    recipientPublicBytes?: Uint8Array;
    aad?: Uint8Array;
  },
): Promise<{ plaintext: Uint8Array; replyPubBytes: Uint8Array | null }> {
  const env = wrapper?.encrypted_envelope;
  if (!env || typeof env !== "object") {
    throw new Error("Missing 'encrypted_envelope' object.");
  }
  if (env.alg !== ENCRYPTED_ALG) {
    throw new Error(`Unsupported encryption alg '${env.alg}' (expected '${ENCRYPTED_ALG}').`);
  }
  const ephPubBytes = b64urlDecode(env.ephemeral_pub || "");
  const nonce = b64urlDecode(env.nonce || "");
  const ct = b64urlDecode(env.ciphertext || "");
  if (ephPubBytes.length !== 32) {
    throw new Error("ephemeral_pub must be 32 bytes");
  }
  if (nonce.length !== 24) {
    throw new Error("nonce must be 24 bytes");
  }

  const subtle = globalThis.crypto.subtle;
  let myPubBytes = options.recipientPublicBytes;
  if (!myPubBytes) {
    const jwk = (await subtle.exportKey("jwk", options.recipientPrivateKey)) as JsonWebKey;
    if (!jwk.x) {
      throw new Error("Unable to determine recipient public key bytes from private key.");
    }
    myPubBytes = b64urlDecode(jwk.x);
  }

  const ephPubKey = await subtle.importKey("raw", toBufferSource(ephPubBytes), { name: "X25519" }, false, []);
  const sharedBits = await subtle.deriveBits(
    { name: "X25519", public: ephPubKey },
    options.recipientPrivateKey,
    256,
  );
  const symKey = await deriveSymmetricKey(new Uint8Array(sharedBits), ephPubBytes, myPubBytes);
  const plaintext = xchacha20Poly1305Decrypt(
    symKey,
    nonce,
    ct,
    options.aad ?? new Uint8Array(0),
  );

  let replyPubBytes: Uint8Array | null = null;
  if (typeof env.reply_pub === "string" && env.reply_pub.trim().length > 0) {
    const decodedReply = b64urlDecode(env.reply_pub);
    if (decodedReply.length !== 32) {
      throw new Error("reply_pub must be 32 bytes");
    }
    replyPubBytes = decodedReply;
  }
  return { plaintext, replyPubBytes };
}

// ---------------------------------------------------------------------------
// RFC 8785 JCS + WebCrypto ES256 Audit Receipt Verification
// ---------------------------------------------------------------------------

export function jcsSerialize(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("RFC 8785 JCS forbids NaN and Infinity floats.");
    }
    if (Object.is(value, -0) || value === 0) {
      return "0";
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => jcsSerialize(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = keys.map((k) => `${JSON.stringify(k)}:${jcsSerialize(obj[k])}`);
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported type for RFC 8785 JCS canonicalization: ${typeof value}`);
}

export function canonicalizeJcs(value: unknown): Uint8Array {
  return new TextEncoder().encode(jcsSerialize(value));
}

export async function verifyAuditReceipt(
  jwsToken: string,
  jwks: JwksDocument | null | undefined,
): Promise<{ valid: boolean; claims: Record<string, unknown> | null; reason: string }> {
  const parts = (jwsToken || "").trim().split(".");
  if (parts.length !== 3) {
    return { valid: false, claims: null, reason: "Malformed compact JWS: expected 3 segments." };
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecode(headerB64)));
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(payloadB64)));
  } catch (err) {
    return { valid: false, claims: null, reason: `Failed to decode JWS segments: ${String(err)}` };
  }

  if (!header || typeof header !== "object" || Array.isArray(header)) {
    return { valid: false, claims: null, reason: "JWS header must be a JSON object." };
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { valid: false, claims: null, reason: "JWS payload must be a JSON object." };
  }

  const hdr = header as Record<string, unknown>;
  const claims = payload as Record<string, unknown>;

  if (hdr.alg !== "ES256") {
    return { valid: false, claims: null, reason: `Unsupported JWS alg: ${String(hdr.alg)}` };
  }
  if (hdr.typ !== AUDIT_RECEIPT_JWS_TYP) {
    return { valid: false, claims: null, reason: `Unexpected JWS typ: ${String(hdr.typ)}` };
  }
  if (hdr.jcs !== "RFC8785") {
    return { valid: false, claims: null, reason: `Expected jcs='RFC8785', got ${String(hdr.jcs)}` };
  }
  if (b64urlEncode(canonicalizeJcs(claims)) !== payloadB64) {
    return { valid: false, claims: null, reason: "Payload is not RFC 8785 canonical JSON." };
  }

  if (!jwks || !Array.isArray(jwks.keys)) {
    return { valid: false, claims: null, reason: "No JWKS keys available for verification." };
  }
  const kid = typeof hdr.kid === "string" && hdr.kid.trim() ? hdr.kid.trim() : undefined;
  if (!kid) {
    return { valid: false, claims: null, reason: "JWS header missing non-empty string 'kid'." };
  }
  const matched = jwks.keys.find(
    (k) => k && k.kty === "EC" && k.crv === "P-256" && k.kid === kid,
  );
  if (!matched) {
    return { valid: false, claims: null, reason: `No matching EC P-256 JWK in JWKS for kid='${kid}'.` };
  }

  const rawSig = b64urlDecode(sigB64);
  if (rawSig.length !== 64) {
    return {
      valid: false,
      claims: null,
      reason: `Invalid ES256 signature length: ${rawSig.length} (expected 64).`,
    };
  }

  try {
    const subtle = globalThis.crypto.subtle;
    const pubKey = await subtle.importKey(
      "jwk",
      matched,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const ok = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      toBufferSource(rawSig),
      toBufferSource(signingInput),
    );
    if (!ok) {
      return { valid: false, claims: null, reason: "Invalid ES256 signature." };
    }
    return {
      valid: true,
      claims,
      reason: `Verified X-Swarm-Audit-Receipt (kid=${kid}, alg=ES256, jcs=RFC8785).`,
    };
  } catch (err) {
    return { valid: false, claims: null, reason: `ES256 verification error: ${String(err)}` };
  }
}

export async function verifyEd25519OwnershipReceipt(
  receipt: Record<string, unknown>,
  options: {
    expectedPublicJwk?: Record<string, unknown> | null;
    expectedPublicKeyB64url?: string | null;
    agentCard?: Record<string, unknown> | null;
  } = {},
): Promise<boolean> {
  try {
    if (!receipt || receipt.alg !== "Ed25519") {
      return false;
    }
    const pubBytes = b64urlDecode(String(receipt.public_key_b64url || ""));
    if (pubBytes.length !== 32) {
      return false;
    }
    const subtle = globalThis.crypto.subtle;
    const digestBuf = await subtle.digest("SHA-256", toBufferSource(pubBytes));
    const digestHex = Array.from(new Uint8Array(digestBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const expectedKid = `ed25519-${digestHex.slice(0, 12)}`;
    if (String(receipt.kid || "").trim() !== expectedKid) {
      return false;
    }

    const pinnedJwk =
      options.expectedPublicJwk ??
      (options.agentCard &&
      typeof options.agentCard.antiReReceiptPublicKey === "object" &&
      options.agentCard.antiReReceiptPublicKey !== null
        ? (options.agentCard.antiReReceiptPublicKey as Record<string, unknown>)
        : null);
    if (pinnedJwk) {
      if (pinnedJwk.kty !== "OKP" || pinnedJwk.crv !== "Ed25519") {
        return false;
      }
      const pinnedBytes = b64urlDecode(String(pinnedJwk.x || ""));
      if (pinnedBytes.length !== pubBytes.length || !pinnedBytes.every((v, idx) => v === pubBytes[idx])) {
        return false;
      }
      if (pinnedJwk.kid && String(pinnedJwk.kid).trim() !== expectedKid) {
        return false;
      }
    }
    if (options.expectedPublicKeyB64url) {
      const pinnedRaw = b64urlDecode(options.expectedPublicKeyB64url);
      if (pinnedRaw.length !== pubBytes.length || !pinnedRaw.every((v, idx) => v === pubBytes[idx])) {
        return false;
      }
    }

    const sigBytes = b64urlDecode(String(receipt.signature_b64url || ""));
    const signedKeys = [
      "build_id",
      "canary_count",
      "canary_root_sha256",
      "input_sha256",
      "issued_at",
      "owner_id",
      "payload_format",
      "watermarked_sha256",
    ] as const;
    const signedObj: Record<string, unknown> = {};
    for (const k of signedKeys) {
      if (!(k in receipt)) {
        return false;
      }
      signedObj[k] = receipt[k];
    }
    const canonical = new TextEncoder().encode(jcsSerialize(signedObj));
    const pubKey = await subtle.importKey("raw", toBufferSource(pubBytes), { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, pubKey, toBufferSource(sigBytes), toBufferSource(canonical));
  } catch {
    return false;
  }
}

function decodeUnverifiedClaims(jwsToken: string): Record<string, unknown> | null {
  const parts = (jwsToken || "").trim().split(".");
  if (parts.length !== 3) {
    return null;
  }
  try {
    const parsed = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// CleanroomGuard Client
// ---------------------------------------------------------------------------

export class CleanroomGuard {
  public readonly baseUrl: string;
  public readonly mode: CleanroomMode;
  public readonly encrypt: boolean;
  public readonly verifyReceipts: boolean;
  public readonly receiptChain: string[] = [];
  public lastReceiptJws: string | null = null;

  public x25519PubBytes: Uint8Array | null = null;
  public x25519Kid = "";
  public jwks: JwksDocument | null = null;
  public blindDiscovery: Record<string, unknown> | null = null;
  public agentCard: Record<string, unknown> | null = null;
  public creditsRemaining: number | null = null;

  private readonly blindTokens: string[];
  private readonly apiKey: string | null;
  private readonly referrerWallet: string | null;
  private readonly paymentHeader?:
    | string
    | ((toolName: string, payload: Record<string, unknown>) => string | Promise<string>);
  private readonly tokenFilePath: string | null;
  private readonly tokenFileEnvelope: Record<string, unknown> | null;
  private readonly fetchImpl: typeof globalThis.fetch;

  static async fromTokenFile(
    filePath: string,
    options: Omit<CleanroomGuardOptions, "mode" | "blindTokens" | "tokenFilePath" | "tokenFileEnvelope"> & {
      persistOnConsume?: boolean;
    } = {},
  ): Promise<CleanroomGuard> {
    const { readFileSync } = await import("node:fs");
    const parsed = JSON.parse(readFileSync(filePath, "utf8")) as
      | string[]
      | ({ issuer?: string; tokens?: string[] } & Record<string, unknown>);
    let tokens: string[];
    let inferredBase = "https://ai-agentz.com";
    let envelope: Record<string, unknown> | null = null;
    if (Array.isArray(parsed)) {
      tokens = parsed.filter((t): t is string => typeof t === "string" && t.trim().length > 0);
    } else if (parsed && typeof parsed === "object" && Array.isArray(parsed.tokens)) {
      tokens = parsed.tokens.filter((t): t is string => typeof t === "string" && t.trim().length > 0);
      if (typeof parsed.issuer === "string" && parsed.issuer.trim()) {
        inferredBase = parsed.issuer.trim();
      }
      envelope = { ...parsed };
    } else {
      throw new Error("Token file must be a JSON array of Blind-x402 tokens or an object with a 'tokens' array.");
    }
    const persist = options.persistOnConsume ?? true;
    return new CleanroomGuard({
      ...options,
      baseUrl: options.baseUrl ?? inferredBase,
      mode: "blind",
      blindTokens: tokens,
      tokenFilePath: persist ? filePath : null,
      tokenFileEnvelope: persist ? envelope : null,
    });
  }

  constructor(options: CleanroomGuardOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "https://ai-agentz.com").replace(/\/+$/, "");
    this.apiKey = typeof options.apiKey === "string" && options.apiKey.trim() ? options.apiKey.trim() : null;
    this.referrerWallet =
      typeof options.referrerWallet === "string" && options.referrerWallet.trim()
        ? options.referrerWallet.trim()
        : null;
    this.mode = options.mode ?? (this.apiKey ? "api_key" : "sandbox");
    this.blindTokens = [...(options.blindTokens ?? [])];
    this.paymentHeader = options.paymentHeader;
    this.encrypt = options.encrypt ?? true;
    this.verifyReceipts = options.verifyReceipts ?? true;
    this.tokenFilePath = options.tokenFilePath ?? null;
    this.tokenFileEnvelope = options.tokenFileEnvelope ? { ...options.tokenFileEnvelope } : null;
    this.fetchImpl = options.fetch ?? globalThis.fetch;
  }

  get remainingBlindTokens(): string[] {
    return [...this.blindTokens];
  }

  private async persistTokenFile(): Promise<void> {
    if (!this.tokenFilePath) {
      return;
    }
    const { writeFileSync, renameSync, chmodSync } = await import("node:fs");
    const { dirname, basename, join } = await import("node:path");
    const remaining = [...this.blindTokens];
    const outObj = this.tokenFileEnvelope
      ? { ...this.tokenFileEnvelope, tokens: remaining, token_count: remaining.length }
      : remaining;
    const tmpPath = join(
      dirname(this.tokenFilePath),
      `.${basename(this.tokenFilePath)}.tmp.${randomBytes(4).toString("hex")}`,
    );
    writeFileSync(tmpPath, `${JSON.stringify(outObj, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    try {
      chmodSync(tmpPath, 0o600);
    } catch {
      // ignore chmod errors on filesystems that don't support POSIX modes
    }
    renameSync(tmpPath, this.tokenFilePath);
  }

  async discover(force = false): Promise<DiscoveryResult> {
    if (!force && this.blindDiscovery && this.agentCard) {
      return {
        blindX402: this.blindDiscovery,
        agentCard: this.agentCard,
        x25519Kid: this.x25519Kid,
        jwks: this.jwks,
      };
    }

    const rBlind = await this.fetchImpl(`${this.baseUrl}/.well-known/blind-x402.json`);
    if (!rBlind.ok) {
      throw new Error(`Discovery failed on /.well-known/blind-x402.json: HTTP ${rBlind.status}`);
    }
    const blindDoc = (await rBlind.json()) as Record<string, unknown>;
    this.blindDiscovery = blindDoc;

    const encMeta = blindDoc.encryptedCleanroom as Record<string, unknown> | undefined;
    if (encMeta && typeof encMeta.publicKeyB64 === "string" && encMeta.publicKeyB64.length > 0) {
      const rawPub = b64urlDecode(encMeta.publicKeyB64);
      if (rawPub.length !== 32) {
        throw new Error(`Expected 32-byte X25519 public key, got ${rawPub.length} bytes.`);
      }
      this.x25519PubBytes = rawPub;
      this.x25519Kid = typeof encMeta.kid === "string" ? encMeta.kid : "";
    }

    const rCard = await this.fetchImpl(`${this.baseUrl}/.well-known/agent-card.json`);
    if (!rCard.ok) {
      throw new Error(`Discovery failed on /.well-known/agent-card.json: HTTP ${rCard.status}`);
    }
    const cardDoc = (await rCard.json()) as Record<string, unknown>;
    this.agentCard = cardDoc;
    const jwks = cardDoc.jwks as JwksDocument | undefined;
    this.jwks = jwks && Array.isArray(jwks.keys) ? jwks : null;

    return {
      blindX402: blindDoc,
      agentCard: cardDoc,
      x25519Kid: this.x25519Kid,
      jwks: this.jwks,
    };
  }

  async call<T = Record<string, unknown>>(
    toolName: string,
    payload: Record<string, unknown>,
    options: CallOptions = {},
  ): Promise<CleanroomResult<T>> {
    const useEncryption =
      options.encrypt !== undefined ? options.encrypt : this.encrypt && this.mode !== "sandbox";
    const chainReceipt = options.chainReceipt ?? true;

    const needsX25519 = useEncryption && this.x25519PubBytes === null;
    const needsJwks = this.verifyReceipts && this.jwks === null;
    if (needsX25519 || needsJwks) {
      await this.discover();
    }

    let requestBody: Record<string, unknown> | EncryptedEnvelopeWrapper = payload;
    let replyKeyPair: CryptoKeyPair | null = null;
    let replyPubBytes: Uint8Array | undefined;

    if (useEncryption) {
      if (!this.x25519PubBytes) {
        throw new Error("Server X25519 public key was not provided by /.well-known/blind-x402.json.");
      }
      replyKeyPair = (await globalThis.crypto.subtle.generateKey(
        { name: "X25519" },
        true,
        ["deriveBits"],
      )) as CryptoKeyPair;
      replyPubBytes = new Uint8Array(
        await globalThis.crypto.subtle.exportKey("raw", replyKeyPair.publicKey),
      );
      requestBody = await sealEncryptedEnvelope(payload, {
        recipientPubBytes: this.x25519PubBytes,
        kid: this.x25519Kid,
        aad: new TextEncoder().encode(toolName),
        replyPubBytes,
      });
    }

    const maxAttempts = this.mode === "blind" ? Math.max(1, this.blindTokens.length) : 1;
    let response: Response | null = null;
    let usedBlindToken: string | null = null;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      usedBlindToken = null;
      if (this.mode === "sandbox") {
        headers[SANDBOX_HEADER] = "true";
      } else if (this.mode === "blind") {
        const token = this.blindTokens[0];
        if (!token) {
          throw new Error("No blind tokens remaining in blindTokens queue.");
        }
        usedBlindToken = token;
        headers[BLIND_TOKEN_HEADER] = token;
      } else if (this.mode === "api_key") {
        if (!this.apiKey) {
          throw new Error("apiKey is required when mode='api_key'.");
        }
        headers[AUTHORIZATION_HEADER] = `Bearer ${this.apiKey}`;
      } else if (this.mode === "exact") {
        const sig =
          typeof this.paymentHeader === "function"
            ? await this.paymentHeader(toolName, payload)
            : this.paymentHeader;
        if (!sig) {
          throw new Error("paymentHeader is required when mode='exact'.");
        }
        headers[PAYMENT_SIGNATURE_HEADER] = sig;
      }

      if (this.referrerWallet) {
        headers[REFERRER_HEADER] = this.referrerWallet;
      }

      if (chainReceipt && this.lastReceiptJws) {
        headers[PREV_RECEIPT_HEADER] = this.lastReceiptJws;
      }

      response = await this.fetchImpl(`${this.baseUrl}/api/v1/${toolName}`, {
        method: "POST",
        headers,
        body: JSON.stringify(requestBody),
      });

      if (response.status === 402 && usedBlindToken !== null) {
        const rawErrBody = await response.text();
        const errTxt = rawErrBody.toLowerCase();
        if (
          errTxt.includes("already redeemed") ||
          errTxt.includes("rejected") ||
          errTxt.includes("invalid") ||
          errTxt.includes("malformed")
        ) {
          if (this.blindTokens[0] === usedBlindToken) {
            this.blindTokens.shift();
            await this.persistTokenFile();
          }
          if (this.blindTokens.length > 0) {
            continue;
          }
        }
        throw new Error(
          `Cleanroom request failed (${toolName}): HTTP 402${rawErrBody ? ` — ${rawErrBody.slice(0, 300)}` : ""}`,
        );
      }
      break;
    }

    if (!response) {
      throw new Error(`Cleanroom request failed (${toolName}): no response received.`);
    }

    if (response.status !== 200 && response.status !== 422) {
      let errDetail = "";
      try {
        errDetail = (await response.text()).slice(0, 300);
      } catch {
        errDetail = "";
      }
      throw new Error(
        `Cleanroom request failed (${toolName}): HTTP ${response.status}${errDetail ? ` — ${errDetail}` : ""}`,
      );
    }

    const rawCredits = response.headers.get(API_CREDITS_REMAINING_HEADER);
    if (rawCredits !== null && /^\d+$/.test(rawCredits.trim())) {
      this.creditsRemaining = Number.parseInt(rawCredits.trim(), 10);
    }

    let respJson = (await response.json()) as Record<string, unknown>;
    let responseEncrypted = false;
    if (respJson && typeof respJson === "object" && "encrypted_envelope" in respJson) {
      if (!replyKeyPair) {
        throw new Error("Received encrypted response without an ephemeral reply key.");
      }
      const opened = await openEncryptedEnvelope(respJson as unknown as EncryptedEnvelopeWrapper, {
        recipientPrivateKey: replyKeyPair.privateKey,
        recipientPublicBytes: replyPubBytes,
        aad: new TextEncoder().encode(toolName),
      });
      respJson = JSON.parse(new TextDecoder().decode(opened.plaintext)) as Record<string, unknown>;
      responseEncrypted = true;
    }

    let receiptJws = response.headers.get(AUDIT_RECEIPT_HEADER);
    if (!receiptJws && respJson && typeof respJson === "object") {
      const meta = respJson._meta as Record<string, unknown> | undefined;
      if (meta && typeof meta["swarm/audit-receipt"] === "string") {
        receiptJws = meta["swarm/audit-receipt"];
      }
    }

    let receiptClaims: Record<string, unknown> | null = null;
    let receiptVerified = false;
    if (receiptJws) {
      if (this.verifyReceipts) {
        const verification = await verifyAuditReceipt(receiptJws, this.jwks);
        receiptVerified = verification.valid;
        receiptClaims = verification.valid
          ? verification.claims
          : decodeUnverifiedClaims(receiptJws);
        if (verification.valid) {
          this.receiptChain.push(receiptJws);
          this.lastReceiptJws = receiptJws;
        }
      } else {
        receiptClaims = decodeUnverifiedClaims(receiptJws);
        this.receiptChain.push(receiptJws);
        this.lastReceiptJws = receiptJws;
      }
    }

    const verified =
      typeof respJson.verified === "boolean" ? respJson.verified : response.status === 200;
    const data = (
      respJson.data && typeof respJson.data === "object" && !Array.isArray(respJson.data)
        ? respJson.data
        : respJson
    ) as T;

    // Only consume the blind token once server confirms a settled 200 PASS (preserves Zero-Debit-on-Failure).
    if (usedBlindToken !== null && response.status === 200 && verified) {
      if (this.blindTokens[0] === usedBlindToken) {
        this.blindTokens.shift();
        await this.persistTokenFile();
      }
    }

    return {
      verified,
      data,
      receiptJws,
      receiptClaims,
      receiptVerified,
      encrypted: useEncryption || responseEncrypted,
    };
  }

  async scrubPii(
    text: string,
    extra: Record<string, unknown> = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    return this.call("x402_cleanroom_pii_firewall", { text, ...extra }, options);
  }

  async scrubHipaa(
    clinicalText: string,
    preserveZip3 = true,
    extra: Record<string, unknown> = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    return this.call(
      "x402_cleanroom_hipaa_phi_scrubber",
      { clinical_text: clinicalText, preserve_zip3: preserveZip3, ...extra },
      options,
    );
  }

  async scanSecrets(
    content: string,
    extra: Record<string, unknown> = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    return this.call("x402_cleanroom_secret_scanner", { content, ...extra }, options);
  }

  async guardFinance(
    payload: Record<string, unknown> | Record<string, unknown>[],
    extra: Record<string, unknown> = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    const body = Array.isArray(payload)
      ? { transfers: payload, ...extra }
      : { ...payload, ...extra };
    return this.call("x402_private_financial_guardrail", body, options);
  }

  async auditContract(
    contractText: string,
    extra: Record<string, unknown> = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    return this.call(
      "x402_cleanroom_contract_risk_audit",
      { contract_text: contractText, ...extra },
      options,
    );
  }

  async buildEvidencePack(
    framework = "eu_ai_act_art12",
    extra: Record<string, unknown> = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    return this.call(
      "x402_compliance_evidence_pack",
      { framework, receipts: [...this.receiptChain], ...extra },
      options,
    );
  }

  async auditReExposure(
    artifactContent: string,
    params: { authorizedOwner?: boolean; artifactType?: string; filename?: string } = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    return this.call(
      "audit_re_exposure",
      {
        artifact_content: artifactContent,
        artifact_type: params.artifactType ?? "auto",
        filename: params.filename ?? "",
        authorized_owner: params.authorizedOwner ?? true,
      },
      options,
    );
  }

  async harCloneSurfaceAudit(
    harPayload: Record<string, unknown> | string,
    params: { authorizedOwner?: boolean } = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    return this.call(
      "har_clone_surface_audit",
      {
        har_payload: harPayload,
        authorized_owner: params.authorizedOwner ?? true,
      },
      options,
    );
  }

  async injectCloneCanaries(
    payload: string,
    ownerId: string,
    params: {
      authorizedOwner?: boolean;
      payloadFormat?: string;
      buildId?: string;
      canaryCount?: number;
    } = {},
    options: CallOptions = {},
  ): Promise<CleanroomResult> {
    const body: Record<string, unknown> = {
      payload,
      owner_id: ownerId,
      payload_format: params.payloadFormat ?? "auto",
      canary_count: params.canaryCount ?? 3,
      authorized_owner: params.authorizedOwner ?? true,
    };
    if (params.buildId !== undefined) {
      body.build_id = params.buildId;
    }
    return this.call("inject_clone_canaries", body, options);
  }
}
