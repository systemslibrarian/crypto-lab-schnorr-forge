# Schnorr Forge Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-schnorr-forge/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/reused_nonce.py` and read it. It already splits each signature into R.x and s,
   and it has BIP-340's tagged hash.
2. Run it. It returns 32 zero bytes, the number 0, which is not a private key. So it wins no games yet.

   ```sh
   python3 run_game.py starters/reused_nonce.py
   ```

3. Change the program until it wins.
4. Then run the same program against a signer that makes its nonces the BIP-340 way:

   ```sh
   python3 run_game.py starters/reused_nonce.py --exercise bip340-nonce
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | Who signed the two messages | What your program returns |
| --- | --- | --- |
| `reused-nonce` | a broken signer that used one nonce for both messages | the private key, as 32 bytes |
| `bip340-nonce` | a signer that makes each nonce from the key and the message | the same, but here no program should win |

`oracle.info()` returns a dictionary with `public_key` (32 bytes), `message_1`, `signature_1`,
`message_2` and `signature_2`. A signature is 64 bytes: R.x, then s. You may call `oracle.info()`
up to 8 times per game, and you return one answer.

Every game makes a new private key. You win when your 32 bytes are a number x from 1 to n - 1,
most significant byte first, and the point P = x·G gives the public key of the game. G is the
generator, a fixed point on the curve secp256k1, and n is the curve order, the number of points in
the group (`N` in the starter). A BIP-340 public key is only P.x, the first coordinate of P. The
numbers x and n - x give the same P.x, so both count.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the two signers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the secp256k1 and BIP-340 code that the two signers use, and small helper functions.
  You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The signers here are small teaching programs. Real software should use a maintained and reviewed
library that makes every nonce as BIP-340 describes.
