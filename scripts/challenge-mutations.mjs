/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/schnorr-recovery.ts';
export const testFile = 'src/challenge/schnorr-recovery.test.ts';

const contract = 'pins the free info calls, the key size, the two messages and what info() discloses';
const fixture = 'reproduces the independent fixture and the published BIP-340 rows with the lab’s own signers';
const fresh = 'is won by the reuse algebra in fresh games, and never without the subtraction or against BIP-340 nonces';
const newGame = 'draws a new key and a new nonce for every game, and the BIP-340 signer never repeats R';
const conditions = 'needs a private key in range and a match with the public key, each on its own';
const explain = 'names the first thing that went wrong in plain words';
const errors = 'stops the game on a wrong return type, an argument to info() or too many calls';
const record = 'records the answer, both conditions and the signer’s key after the game';

export const mutations = [
  // The win conditions, each loosened or removed on its own.
  { name: 'zero counts as a private key', owner: conditions,
    before: 'const isPrivateKey = key >= 1n && key <= N - 1n;',
    after: 'const isPrivateKey = key >= 0n && key <= N - 1n;' },
  { name: 'n and above count as a private key', owner: conditions,
    before: 'const isPrivateKey = key >= 1n && key <= N - 1n;',
    after: 'const isPrivateKey = key >= 1n;' },
  { name: 'the range is dropped from the win', owner: conditions,
    before: 'won: isPrivateKey && matchesPublicKey',
    after: 'won: matchesPublicKey' },
  { name: 'the match is dropped from the win', owner: conditions,
    before: 'won: isPrivateKey && matchesPublicKey',
    after: 'won: isPrivateKey' },
  { name: 'every answer is reported as a win', owner: fresh,
    before: 'won: result.won,',
    after: 'won: true,' },
  { name: 'the answer is compared with R instead of the public key', owner: conditions,
    before: '=== bytesToHex(pair.publicKey);',
    after: '=== bytesToHex(pair.signatures[0].subarray(0, 32));' },
  { name: 'only the even-y key counts, not n minus it', owner: conditions,
    before: 'const matchesPublicKey = reduced !== 0n && ',
    after: 'const matchesPublicKey = reduced !== 0n && G.multiply(reduced).y % 2n === 0n && ' },
  { name: 'the answer is not reduced mod n before the match', owner: conditions,
    before: 'const reduced = mod(key, N);',
    after: 'const reduced = key;' },
  { name: 'zero is multiplied by G', owner: conditions,
    before: 'const matchesPublicKey = reduced !== 0n && ',
    after: 'const matchesPublicKey = ' },

  // The plain-words explanation of the first failed condition.
  { name: 'the n − x text is shown for the key itself', owner: explain,
    before: 'detail: result.key === pair.secret',
    after: 'detail: result.key !== pair.secret' },
  { name: 'every out-of-range number is called zero', owner: explain,
    before: 'detail: result.key === 0n',
    after: 'detail: result.key >= 0n' },
  { name: 'the hint ignores whether R repeats', owner: explain,
    before: 'detail: sameR(pair)',
    after: 'detail: true' },
  { name: 'R is compared as whole signatures', owner: fixture,
    before: 'return bytesToHex(pair.signatures[0].subarray(0, 32)) === bytesToHex(pair.signatures[1].subarray(0, 32));',
    after: 'return bytesToHex(pair.signatures[0]) === bytesToHex(pair.signatures[1]);' },

  // The two signers and what each game draws fresh.
  { name: 'every game has the same key', owner: newGame,
    before: 'const freshSecret = (): bigint => normalizeSecretKey(bytesToBig(randomBytes(32)));',
    after: 'const freshSecret = (): bigint => normalizeSecretKey(0xa11ce5ec17n);' },
  { name: 'every game has the same nonce', owner: newGame,
    before: 'const freshNonce = (): bigint => (bytesToBig(randomBytes(32)) % (N - 1n)) + 1n;',
    after: 'const freshNonce = (): bigint => 0xbadbadbadbeefn;' },
  { name: 'the broken signer stops reusing its nonce', owner: fresh,
    before: "if (signer === 'reused-nonce') {",
    after: "if (signer === 'reused-nonce' && false) {" },
  { name: 'the BIP-340 signer reuses one nonce too', owner: fresh,
    before: "if (signer === 'reused-nonce') {",
    after: 'if (true) {' },
  { name: 'the BIP-340 signer uses random aux', owner: fixture,
    before: "const first = sign(messages[0], key, 'deterministic');",
    after: "const first = sign(messages[0], key, 'random');" },
  { name: 'the BIP-340 signer signs the first message twice', owner: fixture,
    before: "const second = sign(messages[1], key, 'deterministic');",
    after: "const second = sign(messages[0], key, 'deterministic');" },
  { name: 'the broken signer signs the first message twice', owner: fixture,
    before: 'signReusedNonce(messages[0], messages[1], secret,',
    after: 'signReusedNonce(messages[0], messages[0], secret,' },
  { name: 'both messages are the same', owner: contract,
    before: "export const MESSAGES: readonly [string, string] = ['Pay Alice 10 coins', 'Pay Mallory 10000 coins'];",
    after: "export const MESSAGES: readonly [string, string] = ['Pay Alice 10 coins', 'Pay Alice 10 coins'];" },
  { name: 'the game keeps the raw key instead of the even-y key', owner: fixture,
    before: 'secret: first.result.trace.d,',
    after: 'secret: first.result.trace.d0,' },

  // What info() hands out, field by field, and its limits.
  { name: 'info() also hands out the private key', owner: contract,
    before: 'public_key: pair.publicKey,',
    after: 'public_key: pair.publicKey, secret_key: bigTo32(pair.secret),' },
  { name: 'info() hands out R as the public key', owner: contract,
    before: 'public_key: pair.publicKey,',
    after: 'public_key: pair.signatures[0].subarray(0, 32),' },
  { name: 'info() gives the wrong first message', owner: contract,
    before: 'message_1: pair.messages[0],',
    after: 'message_1: pair.messages[1],' },
  { name: 'info() gives the wrong first signature', owner: contract,
    before: 'signature_1: pair.signatures[0],',
    after: 'signature_1: pair.signatures[1],' },
  { name: 'info() gives the wrong second message', owner: contract,
    before: 'message_2: pair.messages[1],',
    after: 'message_2: pair.messages[0],' },
  { name: 'info() gives the wrong second signature', owner: contract,
    before: 'signature_2: pair.signatures[1],',
    after: 'signature_2: pair.signatures[0],' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'the call limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },

  // Wrong answers must be errors, never losses or wins.
  { name: 'the key size is not 32 bytes', owner: contract,
    before: 'export const KEY_BYTES = 32;',
    after: 'export const KEY_BYTES = 33;' },
  { name: 'a short answer is accepted', owner: errors,
    before: 'if (raw.length === KEY_BYTES) return raw;',
    after: 'if (raw.length <= KEY_BYTES) return raw;' },
  { name: 'a long answer is accepted', owner: errors,
    before: 'if (raw.length === KEY_BYTES) return raw;',
    after: 'if (raw.length >= KEY_BYTES) return raw;' },
  { name: 'a number is quietly turned into bytes', owner: errors,
    before: "if (typeof raw === 'number') {",
    after: "if (typeof raw === 'number') return bigTo32(BigInt(raw));\n  if (typeof raw === 'number') {" },
  { name: 'hexadecimal text is quietly turned into bytes', owner: errors,
    before: "if (typeof raw === 'string') {",
    after: "if (typeof raw === 'string') return Uint8Array.from(raw.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));\n  if (typeof raw === 'string') {" },

  // The record that goes into the exported results.
  { name: 'the record names the answer as the signer’s key', owner: record,
    before: 'signer_key: bytesToHex(bigTo32(pair.secret)),',
    after: 'signer_key: bytesToHex(answer),' },
  { name: 'the record always says the key matches', owner: record,
    before: 'matches_public_key: result.matchesPublicKey,',
    after: 'matches_public_key: true,' },
  { name: 'the record always says R repeats', owner: record,
    before: 'same_r_in_both_signatures: sameR(pair),',
    after: 'same_r_in_both_signatures: true,' },
];
