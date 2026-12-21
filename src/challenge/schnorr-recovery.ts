/**
 * Challenge game: recover a signer's private key from two of its BIP-340 signatures.
 *
 * Every game makes a new private key and signs the same two messages with the lab's own code.
 * In the first exercise the signer is the deliberately broken one from the Nonce Reuse tab
 * (attack.ts): it uses one nonce for both messages. In the second exercise the signer is the
 * lab's real BIP-340 signer (bip340.ts), which derives every nonce from the key and the message.
 * The student's program receives only public values: the x-only public key, the two messages
 * and the two signatures. The answer is judged with the lab's own point arithmetic.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { signReusedNonce } from '../schnorr/attack.js';
import { sign } from '../schnorr/bip340.js';
import {
  G,
  N,
  bigTo32,
  bytesToBig,
  bytesToHex,
  mod,
  normalizeSecretKey,
  randomBytes,
  utf8,
  xOnly,
} from '../schnorr/field.js';

/** Which signer made the two signatures: the broken one, or BIP-340's own. */
export type Signer = 'reused-nonce' | 'bip340-nonce';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** The answer is the private key as one 32-byte number, most significant byte first. */
export const KEY_BYTES = 32;
/** Every game signs these two messages, the ones the Nonce Reuse tab starts with. */
export const MESSAGES: readonly [string, string] = ['Pay Alice 10 coins', 'Pay Mallory 10000 coins'];

/** One public key, two messages and their two signatures, and the key that made them. */
export interface SignedPair {
  readonly signer: Signer;
  /** The secret the signer used, in BIP-340's even-y form. It never reaches the student's program. */
  readonly secret: bigint;
  /** The x-only public key P.x, 32 bytes. */
  readonly publicKey: Uint8Array;
  readonly messages: readonly [Uint8Array, Uint8Array];
  /** Each signature is 64 bytes: R.x, then s. */
  readonly signatures: readonly [Uint8Array, Uint8Array];
}

export interface SignOptions {
  /** A fixed private key for tests. Real games always draw a new one. */
  readonly secret?: bigint;
  /** A fixed nonce for the broken signer in tests. Real games always draw a new one. */
  readonly nonce?: bigint;
  /** Fixed messages for tests against the published BIP-340 rows. Real games sign MESSAGES. */
  readonly messages?: readonly [Uint8Array, Uint8Array];
}

/** A new private key and a new nonce, drawn the same way as in the Nonce Reuse tab. */
const freshSecret = (): bigint => normalizeSecretKey(bytesToBig(randomBytes(32)));
const freshNonce = (): bigint => (bytesToBig(randomBytes(32)) % (N - 1n)) + 1n;

/** Sign the two messages with one signer, using the lab's own signing code. */
export function signPair(signer: Signer, options: SignOptions = {}): SignedPair {
  const secret = options.secret ?? freshSecret();
  const messages = options.messages ?? [utf8(MESSAGES[0]), utf8(MESSAGES[1])];
  if (signer === 'reused-nonce') {
    const [first, second] = signReusedNonce(messages[0], messages[1], secret, options.nonce ?? freshNonce());
    return {
      signer,
      secret: first.result.trace.d,
      publicKey: first.result.trace.pubkey,
      messages,
      signatures: [first.result.signature, second.result.signature],
    };
  }
  const key = bigTo32(secret);
  const first = sign(messages[0], key, 'deterministic');
  const second = sign(messages[1], key, 'deterministic');
  return {
    signer,
    secret: first.trace.d,
    publicKey: first.trace.pubkey,
    messages,
    signatures: [first.signature, second.signature],
  };
}

/** Both signatures carry the same R.x, which means the signer used the same nonce twice. */
export function sameR(pair: SignedPair): boolean {
  return bytesToHex(pair.signatures[0].subarray(0, 32)) === bytesToHex(pair.signatures[1].subarray(0, 32));
}

export interface RecoveryEvaluation {
  /** The returned 32 bytes, read as one number, most significant byte first. */
  readonly key: bigint;
  /** The number is from 1 to n − 1, so it can be a private key at all. */
  readonly isPrivateKey: boolean;
  /** (number mod n)·G gives the public key: the same x coordinate. True for the key and for n minus it. */
  readonly matchesPublicKey: boolean;
  readonly won: boolean;
}

/** Judge one answer with the lab's own point arithmetic and state each win condition separately. */
export function evaluateRecovery(answer: Uint8Array, pair: SignedPair): RecoveryEvaluation {
  const key = bytesToBig(answer);
  const isPrivateKey = key >= 1n && key <= N - 1n;
  const reduced = mod(key, N);
  const matchesPublicKey = reduced !== 0n && bytesToHex(xOnly(G.multiply(reduced))) === bytesToHex(pair.publicKey);
  return { key, isPrivateKey, matchesPublicKey, won: isPrivateKey && matchesPublicKey };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainRecovery(
  result: RecoveryEvaluation,
  pair: SignedPair,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Private key recovered',
      detail: result.key === pair.secret
        ? 'The point x·G for your number x gives exactly the public key of this game. So x is the signer’s private key, and two signatures were enough to find it.'
        : 'You returned n − x, where x is the key the signer used. A BIP-340 public key is only one coordinate of the point x·G, and the points x·G and (n − x)·G share it. So both numbers count as the private key.',
    };
  }
  if (!result.isPrivateKey) {
    return {
      title: 'Not a private key',
      detail: result.key === 0n
        ? 'Your 32 bytes are the number 0. A private key is a number from 1 to n − 1.'
        : 'Your 32 bytes are the number n or a larger number. A private key is a number from 1 to n − 1, so reduce your result mod n.',
    };
  }
  return {
    title: 'This key does not match the public key',
    detail: sameR(pair)
      ? 'The point x·G for your number x does not give the public key of this game. Both signatures carry the same R, so the nonce cancels when you subtract s₂ from s₁. Check your division mod n, and check how you computed e₁ and e₂: e = int.from_bytes(tagged_hash("BIP0340/challenge", R.x + P.x + message), "big") % N.'
      : 'The point x·G for your number x does not give the public key of this game. The two signatures carry different R values, so the signer used two different nonces. Subtracting the signatures does not cancel them, and the key stays hidden.',
  };
}

function readKey(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length === KEY_BYTES) return raw;
    throw new Error(`recover(oracle) must return exactly ${KEY_BYTES} bytes, but it returned ${raw.length} bytes. Turn the key x into bytes with x.to_bytes(32, "big").`);
  }
  if (typeof raw === 'number') {
    throw new Error('recover(oracle) must return the private key as 32 bytes, but it returned a number. Turn the number x into bytes with x.to_bytes(32, "big").');
  }
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) returned text, but it must return 32 bytes. Use x.to_bytes(32, "big"), or bytes.fromhex(...) for hexadecimal text.');
  }
  throw new Error('recover(oracle) must return the private key as exactly 32 bytes, most significant byte first: x.to_bytes(32, "big").');
}

export interface SchnorrRecoveryOptions {
  /** Fixed signatures for tests. Real games always make a new key and new signatures. */
  readonly pair?: SignedPair;
}

/** One fresh game for the browser Challenge. */
export function createSchnorrRecoveryChallenge(
  signer: Signer,
  options: SchnorrRecoveryOptions = {},
): StudentGame<Uint8Array> {
  const pair = options.pair ?? signPair(signer);
  const info: WireValue = {
    public_key: pair.publicKey,
    message_1: pair.messages[0],
    signature_1: pair.signatures[0],
    message_2: pair.messages[1],
    signature_2: pair.signatures[1],
  };

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: readKey,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateRecovery(answer, pair);
      return {
        won: result.won,
        ...explainRecovery(result, pair),
        record: {
          exercise: signer,
          public_key: bytesToHex(pair.publicKey),
          returned_key: bytesToHex(answer),
          is_private_key: result.isPrivateKey,
          matches_public_key: result.matchesPublicKey,
          signer_key: bytesToHex(bigTo32(pair.secret)),
          same_r_in_both_signatures: sameR(pair),
        },
      };
    },
  });
}
