# Part 6: Decoding

## Puzzle 1 (CyberChef)

**Final plaintext:** I got a jar of dirt


1. Vigenère Decode (direction: decode), key `dirt`.
   The repeating 4-character blocks matched a 4-letter key. Output starts: `DRTvDRTvDRTuDRQb...`

2. Substitute (direction: decode QWERTY → ABC), Plaintext: `QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbnm`,
   Ciphertext: `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`. Each letter's position on a QWERTY keyboard is mapped back to the
   same position in the standard alphabet. Output starts: `MDEwMDEwMDEgMDAx...`

3. From Base64 (direction: decode). The trailing `=` is Base64 padding. Output: `01001001 00100000 01100111 01101111 ...`

4. From Binary (direction: decode), delimiter: Space. Output: `I got a jar of dirt`





## Puzzle 2 (dCode)

**Final plaintext:** NOT ALL TREASURES SILVER AND GOLD MATE


1. Mono-alphabetic Substitution (direction: decrypt), using the key from Crypto.jpeg to convert letters to digits:
   C→0, E→3, R→4, I→5, S→6, F→7, U→8, N→9.

2. Columnar Transposition (direction: decrypt), 5 columns in order (key 12345), keeping spaces. The 125-character
   ciphertext forms a 5-wide by 25-tall grid; reading it back row by row gives:
   `6 555 4 0 9999 666 666 0 4 444 888 9999 44 333 444 888 44 0 44 777 666 33 888 444 0 9999 6 9 0 8 555 666 9 0 66 9999 4 888`

3. Multi-tap Phone Cipher / SMS (direction: decrypt), with 0 as a word space. Output: `MLG ZOO GIVZHFIVH HROEVI ZMW TLOW NZGV`

4. Atbash Cipher (direction: decrypt; reversed alphabet, A↔Z). Output: `NOT ALL TREASURES SILVER AND GOLD MATE`
