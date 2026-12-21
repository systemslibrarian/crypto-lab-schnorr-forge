import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { challenge, verify } from '../schnorr/bip340.js';
import { N, bigTo32, bytesToBig, bytesToHex, hexToBytes, invN, mod, utf8 } from '../schnorr/field.js';
import {
  INFO_LIMIT,
  KEY_BYTES,
  MESSAGES,
  createSchnorrRecoveryChallenge,
  evaluateRecovery,
  explainRecovery,
  sameR,
  signPair,
  type SignedPair,
  type Signer,
} from './schnorr-recovery.js';

/**
 * Values made by a standalone Python script written from the BIP 340 text, after it had reproduced
 * all 19 published test vectors, plus rows 0, 15 and 16 of the published vectors themselves.
 */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/schnorr-recovery.json', import.meta.url), 'utf8'),
) as {
  n: string;
  reused_nonce: Record<
    'secret_key' | 'nonce' | 'public_key' | 'message_1' | 'signature_1' | 'message_2' | 'signature_2'
    | 'challenge_1' | 'challenge_2' | 'recovered_key' | 'control_value',
    string
  >;
  bip340_rows: Record<
    'secret_key' | 'public_key' | 'aux_rand' | 'message_15' | 'signature_15' | 'message_16' | 'signature_16'
    | 'reuse_algebra_value',
    string
  >;
  row_0: Record<'secret_key' | 'public_key' | 'message' | 'signature', string>;
};

const big = (hex: string): bigint => BigInt(`0x${hex}`);
const key = (value: bigint): Uint8Array => bigTo32(value);
const reused = fixture.reused_nonce;
const rows = fixture.bip340_rows;

/** The fixture's broken-signer pair, made by the lab's own code from the fixture's key and nonce. */
const fixturePair = (): SignedPair =>
  signPair('reused-nonce', { secret: big(reused.secret_key), nonce: big(reused.nonce) });

/** The published BIP-340 rows 15 and 16, made by the lab's own BIP-340 signer. */
const rowsPair = (): SignedPair =>
  signPair('bip340-nonce', {
    secret: big(rows.secret_key),
    messages: [hexToBytes(rows.message_15), hexToBytes(rows.message_16)],
  });

/** Row 0 of the published vectors has the private key 3, small enough that 3 + n still fits in 32 bytes. */
const smallKeyPair = (): SignedPair => ({
  signer: 'bip340-nonce',
  secret: big(fixture.row_0.secret_key),
  publicKey: hexToBytes(fixture.row_0.public_key),
  messages: [hexToBytes(fixture.row_0.message), hexToBytes(fixture.row_0.message)],
  signatures: [hexToBytes(fixture.row_0.signature), hexToBytes(fixture.row_0.signature)],
});

type Info = Record<'public_key' | 'message_1' | 'signature_1' | 'message_2' | 'signature_2', Uint8Array>;
const info = async (game: StudentGame<Uint8Array>): Promise<Info> =>
  await game.oracles.info(null) as unknown as Info;

/**
 * The student's program in TypeScript: compute both challenges, subtract the two signatures and
 * divide. `subtract: false` is the control: one signature alone, s₁·e₁⁻¹, with the nonce still in it.
 */
function recoverKey(given: Info, subtract = true): Uint8Array {
  const r1 = given.signature_1.subarray(0, 32);
  const r2 = given.signature_2.subarray(0, 32);
  const s1 = bytesToBig(given.signature_1.subarray(32));
  const s2 = bytesToBig(given.signature_2.subarray(32));
  const e1 = challenge(r1, given.public_key, given.message_1);
  const e2 = challenge(r2, given.public_key, given.message_2);
  return key(subtract ? mod((s1 - s2) * invN(e1 - e2), N) : mod(s1 * invN(e1), N));
}

const conditions = (answer: bigint | Uint8Array, pair: SignedPair): unknown => {
  const { isPrivateKey, matchesPublicKey, won } = evaluateRecovery(
    answer instanceof Uint8Array ? answer : key(answer),
    pair,
  );
  return { isPrivateKey, matchesPublicKey, won };
};

describe('Schnorr key-recovery Challenge', () => {
  it('pins the free info calls, the key size, the two messages and what info() discloses', async () => {
    expect(INFO_LIMIT).toBe(8);
    expect(KEY_BYTES).toBe(32);
    expect(MESSAGES).toEqual(['Pay Alice 10 coins', 'Pay Mallory 10000 coins']);
    expect(N).toBe(big(fixture.n));

    const pair = fixturePair();
    const given = await info(createSchnorrRecoveryChallenge('reused-nonce', { pair }));
    expect(Object.keys(given).sort()).toEqual(['message_1', 'message_2', 'public_key', 'signature_1', 'signature_2']);
    expect(bytesToHex(given.public_key)).toBe(reused.public_key);
    expect(bytesToHex(given.message_1)).toBe(reused.message_1);
    expect(bytesToHex(given.signature_1)).toBe(reused.signature_1);
    expect(bytesToHex(given.message_2)).toBe(reused.message_2);
    expect(bytesToHex(given.signature_2)).toBe(reused.signature_2);

    // Neither the key nor the nonce is ever handed out, in either form.
    const everything = Object.values(given).map(bytesToHex).join('');
    for (const secret of [reused.secret_key, reused.recovered_key, reused.nonce]) {
      expect(everything).not.toContain(secret);
    }
    const fixed = await info(createSchnorrRecoveryChallenge('bip340-nonce'));
    expect(Object.keys(fixed).sort()).toEqual(Object.keys(given).sort());
    expect(new TextDecoder().decode(fixed.message_1)).toBe(MESSAGES[0]);
    expect(new TextDecoder().decode(fixed.message_2)).toBe(MESSAGES[1]);
  });

  it('reproduces the independent fixture and the published BIP-340 rows with the lab’s own signers', () => {
    const pair = fixturePair();
    expect(bytesToHex(pair.publicKey)).toBe(reused.public_key);
    expect(bytesToHex(pair.signatures[0])).toBe(reused.signature_1);
    expect(bytesToHex(pair.signatures[1])).toBe(reused.signature_2);
    expect(bytesToHex(pair.messages[0])).toBe(bytesToHex(utf8(MESSAGES[0])));
    expect(bytesToHex(pair.messages[1])).toBe(bytesToHex(utf8(MESSAGES[1])));
    // The fixture key has an odd-y public key, so the signer used n − key: the recovered key.
    expect(pair.secret).toBe(big(reused.recovered_key));
    expect(challenge(pair.signatures[0].subarray(0, 32), pair.publicKey, pair.messages[0])).toBe(big(reused.challenge_1));
    expect(challenge(pair.signatures[1].subarray(0, 32), pair.publicKey, pair.messages[1])).toBe(big(reused.challenge_2));
    expect(sameR(pair)).toBe(true);

    const published = rowsPair();
    expect(bytesToHex(published.publicKey)).toBe(rows.public_key);
    expect(bytesToHex(published.signatures[0])).toBe(rows.signature_15);
    expect(bytesToHex(published.signatures[1])).toBe(rows.signature_16);
    expect(sameR(published)).toBe(false);

    expect(evaluateRecovery(hexToBytes(reused.recovered_key), pair).won).toBe(true);
    expect(evaluateRecovery(hexToBytes(reused.secret_key), pair).won).toBe(true);
    expect(evaluateRecovery(hexToBytes(reused.control_value), pair).won).toBe(false);
    expect(evaluateRecovery(hexToBytes(rows.reuse_algebra_value), published).won).toBe(false);
    expect(evaluateRecovery(hexToBytes(rows.secret_key), published).won).toBe(true);
  });

  it('is won by the reuse algebra in fresh games, and never without the subtraction or against BIP-340 nonces', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createSchnorrRecoveryChallenge('reused-nonce');
      const outcome = await game.finish(game.parseResult(recoverKey(await info(game))));
      expect(outcome).toMatchObject({ won: true, title: 'Private key recovered' });

      const control = createSchnorrRecoveryChallenge('reused-nonce');
      const lost = await control.finish(control.parseResult(recoverKey(await info(control), false)));
      expect(lost).toMatchObject({ won: false, title: 'This key does not match the public key' });

      const fixed = createSchnorrRecoveryChallenge('bip340-nonce');
      const refused = await fixed.finish(fixed.parseResult(recoverKey(await info(fixed))));
      expect(refused).toMatchObject({ won: false, title: 'This key does not match the public key' });
      expect(refused.detail).toContain('different R values');

      const starter = createSchnorrRecoveryChallenge('reused-nonce');
      await info(starter);
      expect(await starter.finish(starter.parseResult(new Uint8Array(32)))).toMatchObject({ won: false, title: 'Not a private key' });
    }
  });

  it('draws a new key and a new nonce for every game, and the BIP-340 signer never repeats R', () => {
    const signers: readonly Signer[] = ['reused-nonce', 'bip340-nonce'];
    for (const signer of signers) {
      const [first, second] = [signPair(signer), signPair(signer)];
      expect(bytesToHex(first.publicKey)).not.toBe(bytesToHex(second.publicKey));
      expect(first.secret).not.toBe(second.secret);
      expect(bytesToHex(first.signatures[0])).not.toBe(bytesToHex(second.signatures[0]));
      for (const pair of [first, second]) {
        expect(pair.signer).toBe(signer);
        expect(sameR(pair)).toBe(signer === 'reused-nonce');
        pair.signatures.forEach((signature, index) => {
          expect(verify(signature, pair.messages[index]!, pair.publicKey).valid).toBe(true);
        });
      }
      // A key recovered in one game is the wrong key in the next one.
      expect(conditions(first.secret, second)).toEqual({ isPrivateKey: true, matchesPublicKey: false, won: false });
    }
    // The nonce is drawn again even when the key stays the same, and the key even when the nonce stays.
    const secret = big(reused.secret_key);
    const sameKey = [signPair('reused-nonce', { secret }), signPair('reused-nonce', { secret })];
    expect(bytesToHex(sameKey[0]!.signatures[0].subarray(0, 32))).not.toBe(bytesToHex(sameKey[1]!.signatures[0].subarray(0, 32)));
    const nonce = big(reused.nonce);
    const sameNonce = [signPair('reused-nonce', { nonce }), signPair('reused-nonce', { nonce })];
    expect(bytesToHex(sameNonce[0]!.publicKey)).not.toBe(bytesToHex(sameNonce[1]!.publicKey));
  });

  it('needs a private key in range and a match with the public key, each on its own', () => {
    const pair = fixturePair();
    const d = pair.secret;
    const all = { isPrivateKey: true, matchesPublicKey: true, won: true };
    expect(conditions(d, pair)).toEqual(all);
    expect(conditions(N - d, pair)).toEqual(all);
    expect(conditions(mod(d + 1n, N), pair)).toEqual({ ...all, matchesPublicKey: false, won: false });
    expect(conditions(0n, pair)).toEqual({ isPrivateKey: false, matchesPublicKey: false, won: false });
    expect(conditions(N, pair)).toEqual({ isPrivateKey: false, matchesPublicKey: false, won: false });
    expect(conditions((1n << 256n) - 1n, pair)).toEqual({ isPrivateKey: false, matchesPublicKey: false, won: false });

    // Key 3 plus n still fits in 32 bytes: it matches the public key but is not a private key.
    const small = smallKeyPair();
    expect(small.secret).toBe(3n);
    expect(conditions(3n, small)).toEqual(all);
    expect(conditions(N - 3n, small)).toEqual(all);
    expect(conditions(N + 3n, small)).toEqual({ ...all, isPrivateKey: false, won: false });
    expect(conditions(4n, small)).toEqual({ ...all, matchesPublicKey: false, won: false });
  });

  it('names the first thing that went wrong in plain words', () => {
    const pair = fixturePair();
    const published = rowsPair();
    const explain = (answer: bigint, against = pair): string => {
      const { title, detail } = explainRecovery(evaluateRecovery(key(answer), against), against);
      return `${title}: ${detail}`;
    };
    expect(explain(pair.secret)).toBe(
      'Private key recovered: The point x·G for your number x gives exactly the public key of this game. So x is the signer’s private key, and two signatures were enough to find it.',
    );
    expect(explain(N - pair.secret)).toContain('You returned n − x');
    expect(explain(N - pair.secret)).toContain('both numbers count as the private key');
    expect(explain(0n)).toBe('Not a private key: Your 32 bytes are the number 0. A private key is a number from 1 to n − 1.');
    expect(explain(N + 5n)).toContain('Not a private key: Your 32 bytes are the number n or a larger number.');
    expect(explain(N + 5n)).toContain('reduce your result mod n');
    expect(explain(big(reused.control_value))).toContain('This key does not match the public key');
    expect(explain(big(reused.control_value))).toContain('Both signatures carry the same R, so the nonce cancels when you subtract s₂ from s₁');
    expect(explain(big(reused.control_value))).toContain('e = int.from_bytes(tagged_hash("BIP0340/challenge", R.x + P.x + message), "big") % N');
    expect(explain(big(rows.reuse_algebra_value), published)).toContain('The two signatures carry different R values');
    expect(explain(big(rows.reuse_algebra_value), published)).toContain('the key stays hidden');
  });

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const pair = fixturePair();
    const game = createSchnorrRecoveryChallenge('reused-nonce', { pair });
    const answer = hexToBytes(reused.recovered_key);
    expect(game.parseResult(answer)).toBe(answer);
    expect(() => game.parseResult(new Uint8Array(31))).toThrow(/exactly 32 bytes, but it returned 31 bytes.*x\.to_bytes\(32, "big"\)/);
    expect(() => game.parseResult(new Uint8Array(33))).toThrow(/exactly 32 bytes, but it returned 33 bytes/);
    expect(() => game.parseResult(new Uint8Array(0))).toThrow(/exactly 32 bytes, but it returned 0 bytes/);
    expect(() => game.parseResult(12345)).toThrow(/it returned a number.*x\.to_bytes\(32, "big"\)/);
    expect(() => game.parseResult(reused.recovered_key)).toThrow(/returned text.*bytes\.fromhex/);
    for (const wrong of [null, undefined, true, [1, 2, 3], { key: answer }]) {
      expect(() => game.parseResult(wrong)).toThrow(/exactly 32 bytes, most significant byte first/);
    }
    expect(await info(game)).toBeTruthy();
    expect(await game.oracles.info([])).toBeTruthy();
    await expect(game.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);

    const busy = createSchnorrRecoveryChallenge('reused-nonce', { pair });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records the answer, both conditions and the signer’s key after the game', async () => {
    const game = createSchnorrRecoveryChallenge('reused-nonce', { pair: fixturePair() });
    const outcome = await game.finish(game.parseResult(hexToBytes(reused.secret_key)));
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({
      exercise: 'reused-nonce',
      public_key: reused.public_key,
      returned_key: reused.secret_key,
      is_private_key: true,
      matches_public_key: true,
      signer_key: reused.recovered_key,
      same_r_in_both_signatures: true,
    });

    const fixed = createSchnorrRecoveryChallenge('bip340-nonce', { pair: rowsPair() });
    const lost = await fixed.finish(fixed.parseResult(hexToBytes(rows.reuse_algebra_value)));
    expect(lost.record).toEqual({
      exercise: 'bip340-nonce',
      public_key: rows.public_key,
      returned_key: rows.reuse_algebra_value,
      is_private_key: true,
      matches_public_key: false,
      signer_key: bytesToHex(key(rowsPair().secret)),
      same_r_in_both_signatures: false,
    });
  });
});
