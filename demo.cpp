#include <iostream>
#include <string>
#include <cctype>
#include "rsa.h"

using namespace std;

int main()
{
    uint64 p, q, e;
    uint64 n = 0;
    uint64 d = 0;

    // keep asking until generate_keys accepts the numbers
    while (true)
    {
        cout << "Enter p q e: ";
        cin >> p >> q >> e;
        try
        {
            generate_keys(p, q, e, n, d);
            break;
        }
        catch (const invalid_argument &ex)
        {
            cout << "Error: " << ex.what() << endl;
        }
    }

    int k = block_size(n);
    cout << "Public key: n = " << n << ", e = " << e << endl;
    cout << "Private key: d = " << d << endl;
    cout << "Block size: " << k << " letters" << endl;

    cin.ignore(1000, '\n'); // throw away the rest of the line before getline
    string message;
    cout << "Message: ";
    getline(cin, message);

    // cleaned message
    string cleaned = "";
    for (int i = 0; i < (int)message.size(); i++)
    {
        if (isalpha((unsigned char)message[i]))
        {
            cleaned += (char)toupper((unsigned char)message[i]);
        }
    }
    cout << "Cleaned: " << cleaned << endl;

    // plaintext numbers, padded with X just like encrypt_text does
    string padded = cleaned;
    while (padded.size() % k != 0)
    {
        padded += 'X';
    }
    cout << "Plaintext blocks:";
    for (int i = 0; i < (int)padded.size(); i += k)
    {
        uint64 M = 0;
        for (int j = 0; j < k; j++)
        {
            M = M * 100 + (padded[i + j] - 'A');
        }
        cout << " " << M;
    }
    cout << endl;

    string cipher = encrypt_text(message, n, e);
    cout << "Ciphertext: " << cipher << endl;
    cout << "Decrypted: " << decrypt_text(cipher, n, d) << endl;
    return 0;
}
