import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import reusedNonceSolution from '../python/solutions/reused_nonce.py?raw';
import reusedNonceStarter from '../python/starters/reused_nonce.py?raw';
import { INFO_LIMIT, createSchnorrRecoveryChallenge } from './challenge/schnorr-recovery.js';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(32); }';

const RECOVERY_SUCCESS = 'Recovery success is the share of fresh games you won. A game counts as won when your 32 bytes are a number x from 1 to n − 1 and x·G gives the public key of that game. The numbers x and n − x give the same BIP-340 public key, so both count. The result is about this lab’s deliberately broken signer and its BIP-340 signer. It says nothing about a real wallet.';

const INPUT_HINT = 'Return the private key x as exactly 32 bytes, most significant byte first: x.to_bytes(32, "big").';

const API_HINT = 'def recover(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "public_key" (32 bytes), "message_1", "signature_1", "message_2" and "signature_2". A signature is 64 bytes: R.x, then s.';

const BUDGET = `Calling oracle.info() is free, up to ${INFO_LIMIT} times per game. You get one answer per game.`;

const READING = [
  {
    href: 'https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki',
    label: 'BIP 340, sections Public Key Generation, Default Signing and Alternative Signing',
  },
  { href: 'https://doi.org/10.1007/BF00196725', label: 'Schnorr (1991), the original signature scheme' },
];

export const reusedNonce: StudentExercise<Uint8Array> = {
  id: 'schnorr-reused-nonce',
  label: 'Recover the key when one nonce was used twice',
  description:
    'A broken signer used the same secret nonce k for two different messages. Both signatures are valid, and both carry the same R.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'BIP-340 Schnorr signatures over secp256k1, made with this lab’s own code. A signature is R.x and s, where s = k + e·x mod n: x is the private key, k is a secret nonce and e is the challenge hash. This signer is deliberately broken. It signs both messages with one nonce.',
    game:
      'You receive the public key, the two messages and their two valid signatures. Return the private key. SHA-256 and whole numbers are enough: you need no curve arithmetic.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often two signatures with one shared nonce give away the private key: never, sometimes or always.',
    notes: ['The starter already defines N, the curve order n, and tagged_hash, the hash that BIP-340 uses to make e.'],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedNonceStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedNonceSolution,
    title: 'Subtract the two signatures, then divide',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'Both signatures carry the same R, so the signer used the same nonce k twice. Subtracting s₂ = k + e₂·x from s₁ = k + e₁·x cancels k and leaves s₁ − s₂ = (e₁ − e₂)·x mod n. Anyone can compute e₁ and e₂ from public values, so dividing by e₁ − e₂ gives x. The signer in the second exercise makes a new nonce from the key and each message, so k does not cancel there.',
  },
  createGame: () => createSchnorrRecoveryChallenge('reused-nonce'),
};

export const bip340Nonce: StudentExercise<Uint8Array> = {
  id: 'schnorr-bip340-nonce',
  label: 'Run the same attack against BIP-340’s own nonces',
  description:
    'This signer makes each nonce the BIP-340 way, from the private key, the public key and the message. Two different messages get two different nonces.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'The same signature scheme and the same two messages, signed with this lab’s real BIP-340 signer. Each nonce comes from a tagged hash of the private key, the public key and the message. This game sets the extra random input, aux_rand, to 32 zero bytes, which BIP-340 allows.',
    game:
      'You receive the same kind of public values as in the first exercise. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will recover the key here.',
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedNonceStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedNonceSolution,
    title: 'The same program, against BIP-340 nonces',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. Here the two signatures carry different R values, because each nonce comes from the private key and the message. Now s₁ − s₂ = (k₁ − k₂) + (e₁ − e₂)·x, and k₁ − k₂ is unknown, so the division gives a number that is not the key. The fix is in the signer: the verifier accepts both kinds of signature.',
  },
  createGame: () => createSchnorrRecoveryChallenge('bip340-nonce'),
};

export function mountSchnorrForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [reusedNonce, bip340Nonce],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a signer’s private key from two of its signatures.',
    intro:
      'In the tab “Nonce Reuse → Key Recovery”, the lab recovers a private key for you. Here you write that recovery yourself in Python and measure how often it works. The first signer is broken: it signs two messages with the same nonce, a secret number that must be used only once. The second signer makes its nonces the BIP-340 way, so the same program should fail there.',
    rules:
      'Every game makes a new private key and signs the same two messages. You win a game when your 32 bytes are a number x from 1 to n − 1 and the point P = x·G gives the public key you were given. G is the generator, a fixed point on the curve secp256k1, and n is the curve order, the number of points in the group. A BIP-340 public key is only P.x, the first coordinate of P. The numbers x and n − x give the same P.x, so both count. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new private key. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what the lab decided about your number. The signer’s private key and its nonces are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you expect each exercise to be won.',
        'Run the starter without changing it. It returns 32 zero bytes. Explain why the lab does not accept that as a private key.',
        'Write the recovery for the first exercise, then compare your measured success with your prediction.',
        'Switch to the second exercise and run the same program. Compare the two R values, which the starter prints, and explain why the program fails there.',
        'Name the one secret value that the broken signer uses twice and the BIP-340 signer makes new for each message.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'schnorr-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'schnorr-forge-challenge.json',
  });
}
