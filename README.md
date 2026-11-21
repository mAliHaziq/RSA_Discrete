# RSA Project - Discrete Structures, Fall 2026

Group members:
- Ali Haziq - 25L-0686
- Shabi Ul Hassan - 25L-0636
- Nabil Anwar - 25L-0816

Section: BCS-3H

## Files

| File | Contents |
|---|---|
| computations.pdf | Part A, handwritten and scanned |
| rsa.h | declarations for B0 to B8 |
| rsa.cpp | implementation of B0 to B8 |
| test_rsa.cpp | B9 tests, runs every assert from the handout |
| demo.cpp | B9 interactive demo |
| break_key.cpp | B10, breaks the toy public key |

Language: C++17. Only +, -, *, / and % are used on integers. No __int128, pow, GMP, Boost or OpenSSL.

## Compile and run

Tests:

    g++ -std=c++17 -O2 rsa.cpp test_rsa.cpp -o test_rsa
    ./test_rsa

Expected output ends with `All tests passed`.

Demo:

    g++ -std=c++17 -O2 rsa.cpp demo.cpp -o demo
    ./demo

Break the toy key:

    g++ -std=c++17 -O2 rsa.cpp break_key.cpp -o break_key
    ./break_key

## Implementation notes

- mul_mod (B0) multiplies by repeated doubling, so a * b is never computed directly and nothing overflows.
- mod_exp (B1) is square and multiply (Rosen Algorithm 5) and uses mul_mod for every product.
- extended_gcd (B3) divides forward, saves the quotients, then substitutes backward, the same way as by hand.
- mod_inverse (B4) casts m to long long before taking s % m, so a negative s is handled correctly.
- is_prime (B5) uses the condition d <= n / d instead of d * d <= n to avoid overflow.
- block_size (B8) returns the largest k such that 2525...25 (k times) is less than n, with k at most 9.
- All errors are reported by throwing invalid_argument with a short message.

## Sample demo run

    Enter p q e: 43 59 13
    Public key: n = 2537, e = 13
    Private key: d = 937
    Block size: 2 letters
    Message: Stop!
    Cleaned: STOP
    Plaintext blocks: 1819 1415
    Ciphertext: 2081 2182
    Decrypted: STOP

## Output of break_key

    p = 1000003
    q = 1000033
    phi = 1000034000064
    Private key d = 983264276609
    Decrypted message: NUMBERTHEORYISFUNX

The message is NUMBER THEORY IS FUN. The last X is padding (block size k = 6, 18 letters, 3 blocks).

This attack works only because n is small: trial division needs about 10^6 steps here, but about 10^308 steps for a real 2048-bit key.

## Sources

Rosen, Discrete Mathematics and Its Applications (sections 4.1 to 4.4 and 4.6), and the lecture slides "Number Theory for RSA". No other sources were used.
