/** TypeScript definitions for @crypshift/node (native napi-rs Post-Quantum Crypto-Agility SDK). */

export interface EnvelopeMetadata {
  version: number;
  kemSuite: string;
  aeadSuite: string;
  keyId: string | null;
}

export interface ReSealResult {
  envelope: Buffer;
  migrated: boolean;
}

export interface VerifyResult {
  suite: string;
  keyId: string;
}

export interface TokenValidationOptions {
  nowUnix?: number | null;
  expectedIssuer?: string | null;
  expectedAudience?: string | null;
  clockSkewSecs?: number | null;
}

export interface VerifiedToken {
  payload: Buffer;
  suite: string;
  keyId: string;
}

export class KemKeySet {
  constructor();
  readonly primaryKeyId: string | null;
  generateAndSetPrimary(engine: PolicyEngine): string;
  revoke(keyId: string): void;
  status(keyId: string): "primary" | "decrypt_only" | "revoked" | null;
  toSealedBytes(kek: Buffer): Buffer;
  static fromSealedBytes(sealed: Buffer, kek: Buffer): KemKeySet;
  saveSealed(path: string, kek: Buffer): void;
  static loadSealed(path: string, kek: Buffer): KemKeySet;
}

export class SigningKeySet {
  constructor();
  readonly primaryKeyId: string | null;
  generateAndSetPrimary(engine: PolicyEngine): string;
  revoke(keyId: string): void;
  exportPublicTrustBundleJson(): string;
  status(keyId: string): "primary" | "verify_only" | "revoked" | null;
  toSealedBytes(kek: Buffer): Buffer;
  static fromSealedBytes(sealed: Buffer, kek: Buffer): SigningKeySet;
  saveSealed(path: string, kek: Buffer): void;
  static loadSealed(path: string, kek: Buffer): SigningKeySet;
}

export class PolicyEngine {
  constructor();
  static fromYaml(yaml: string): PolicyEngine;
  static fromJson(json: string): PolicyEngine;
  readonly policyId: string;
  readonly backendName: string;
  metricsJson(): string;
  reloadYaml(yaml: string): void;
  signPolicyBundleJson(
    signingKeyset: SigningKeySet,
    sequence: number,
    issuedAtUnix: number,
    expiresAtUnix: number,
    targetPolicyYaml: string,
  ): string;
  reloadSignedBundle(bundleJson: string, trustBundleJson: string, nowUnix: number): number;
  inspectEnvelope(envelope: Buffer): EnvelopeMetadata;
  needsMigration(envelope: Buffer, keyset?: KemKeySet | null): boolean;
  sealEnvelopeWithKeyset(keyset: KemKeySet, aad: Buffer, plaintext: Buffer): Buffer;
  openEnvelopeWithKeyset(keyset: KemKeySet, aad: Buffer, envelope: Buffer): Buffer;
  reSealEnvelope(keyset: KemKeySet, aad: Buffer, envelope: Buffer): ReSealResult;
  reSealFromLegacyRsaOaep(
    algorithm: string,
    pkcs8DerSk: Buffer,
    legacyCiphertext: Buffer,
    targetKeyset: KemKeySet,
    targetAad: Buffer,
    oaepLabel?: Buffer | null,
  ): Buffer;
  verifyLegacyTransition(
    algorithm: string,
    publicKey: Buffer,
    message: Buffer,
    signature: Buffer,
  ): void;
  signWithKeyset(keyset: SigningKeySet, message: Buffer): Buffer;
  verifyWithTrustBundle(trustBundleJson: string, message: Buffer, signature: Buffer): VerifyResult;
  issueTokenWithKeyset(keyset: SigningKeySet, payload: Buffer): string;
  verifyTokenWithTrustBundle(
    trustBundleJson: string,
    token: string,
    options?: TokenValidationOptions | null,
  ): VerifiedToken;
}

