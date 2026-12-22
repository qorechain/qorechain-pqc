export interface KeyPair { publicKey: Uint8Array; secretKey: Uint8Array; }
export interface SignOptions {
  /**
   * Randomized (hedged) signing per FIPS-204. Default false: signatures are
   * DETERMINISTIC, reproducible against the shared cross-language test vectors.
   * QoreChain's on-chain PQC verifier accepts both.
   */
  hedged?: boolean;
}
export interface SigScheme {
  readonly name: string;
  keygen(seed?: Uint8Array): KeyPair;
  sign(secretKey: Uint8Array, message: Uint8Array, opts?: SignOptions): Uint8Array;
  /**
   * True for a key of this level's exact size whose t1 part (every byte after
   * the 32-byte rho) is all zero, including the all-zero key. Such a key
   * protects nothing; verify returns false for it. Other lengths return false.
   */
  isDegeneratePublicKey(publicKey: Uint8Array): boolean;
  /** Never throws: malformed input, and a key isDegeneratePublicKey flags, return false. */
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
  /** The chain's key structure rule; only ML-DSA-65 and ML-DSA-87 keys are judged. Never throws. */
  isWeakPublicKey(publicKey: Uint8Array): boolean;
}
export interface KemScheme {
  readonly name: string;
  keygen(seed?: Uint8Array): KeyPair;
  encapsulate(publicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(secretKey: Uint8Array, cipherText: Uint8Array): Uint8Array;
  /** The chain's key structure rule; only ML-KEM-1024 keys are judged. Never throws. */
  isWeakPublicKey(publicKey: Uint8Array): boolean;
}
export const mldsa44: SigScheme; export const mldsa65: SigScheme; export const mldsa87: SigScheme;
export const mlkem512: KemScheme; export const mlkem768: KemScheme; export const mlkem1024: KemScheme;
export const mldsa: SigScheme; export const mlkem: KemScheme;
/**
 * Whether publicKey fails the chain's key structure rule (version 2): its public
 * vector is not the shape an honest key generation produces. Only 'ml-dsa-65',
 * 'ml-dsa-87' and 'ml-kem-1024' keys of the exact size are judged; anything
 * else returns false. Never throws.
 */
export function isWeakPublicKey(algorithm: string, publicKey: Uint8Array): boolean;
export function shake256(data: Uint8Array, outLen?: number): Uint8Array;
export function pubkeyHash(publicKey: Uint8Array, len?: number): Uint8Array;
export type SignBytesVersion = 'v1' | 'v2';
export const HYBRID_SIGN_BYTES_V2_DOMAIN: 'qorechain-pqc-hybrid-v2';
/** Alias of HYBRID_SIGN_BYTES_V2_DOMAIN. */
export const HYBRID_SIGN_BYTES_DOMAIN: 'qorechain-pqc-hybrid-v2';
/** Every upgrade-plan name that switched a network to v2, newest first. */
export const SIGN_BYTES_V2_UPGRADES: readonly ['v3.2.0', 'v3.1.98'];
/** @deprecated The primary name only; a network may have switched under any name in SIGN_BYTES_V2_UPGRADES. */
export const SIGN_BYTES_V2_UPGRADE: 'v3.2.0';
export const LEGACY_SIGN_BYTES_CHAINS: readonly string[];
/** Legacy v1: BE32(len b0) ‖ b0 ‖ BE32(len auth) ‖ auth. */
export function hybridSignBytesV1(bodyWithoutPqcExt: Uint8Array, authInfoBytes: Uint8Array): Uint8Array;
/** v2: domain ‖ BE64(len chainId) ‖ chainId ‖ BE32(len b0) ‖ b0 ‖ BE32(len auth) ‖ auth. */
export function hybridSignBytesV2(chainId: string, bodyWithoutPqcExt: Uint8Array, authInfoBytes: Uint8Array): Uint8Array;
/** Version-dispatching builder; `version` is required. */
export function hybridSignBytes(version: SignBytesVersion, chainId: string, bodyWithoutPqcExt: Uint8Array, authInfoBytes: Uint8Array): Uint8Array;
/** Mirror of the chain's SignBytesVersionFor (height compared numerically). */
export function signBytesVersionFor(chainId: string, v2AppliedHeight: string | number | bigint | null | undefined): SignBytesVersion;
/** signBytesVersionFor over every name in SIGN_BYTES_V2_UPGRADES: the greatest applied height decides. */
export function signBytesVersionForApplied(chainId: string, appliedHeights: Record<string, string | number | bigint | null | undefined> | Map<string, string | number | bigint | null | undefined> | null | undefined): SignBytesVersion;
export function batchVerify(scheme: SigScheme, items: { publicKey: Uint8Array; message: Uint8Array; signature: Uint8Array }[]): number;
export const VERSION: string;
