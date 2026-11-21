#include <iostream>
#include "rsa.h"

using namespace std;

int main()
{
    uint64 n = 1000036000099ULL;
    uint64 e = 65537;
    string ciphertext = "0614157364221 0502078796304 0031583460315";

    // step 1: trial division, the first divisor we find is p
    uint64 p = 2;
    while (n % p != 0)
    {
        p++;
    }
    uint64 q = n / p;

    // step 2: phi and the private key
    uint64 phi = (p - 1) * (q - 1);
    uint64 d = mod_inverse(e, phi);

    // step 3: decrypt
    string message = decrypt_text(ciphertext, n, d);

    cout << "p = " << p << endl;
    cout << "q = " << q << endl;
    cout << "phi = " << phi << endl;
    cout << "Private key d = " << d << endl;
    cout << "Decrypted message: " << message << endl;
    return 0;
}
