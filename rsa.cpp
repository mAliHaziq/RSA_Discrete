#include <cctype>
#include <vector>
#include "rsa.h"

using namespace std;

// B0: (a * b) mod m by repeated doubling, so we never write a * b directly
// every value stays below m < 2^63 so a + a can never overflow
uint64 mul_mod(uint64 a, uint64 b, uint64 m)
{
    if (m == 0)
    {
        throw invalid_argument("modulus is zero");
    }
    a = a % m;
    b = b % m;
    uint64 result = 0;

    while (b > 0)
    {
        // last bit of b is 1, so this copy of a counts
        if (b % 2 == 1)
        {
            result = (result + a) % m;
        }
        a = (a + a) % m; // a doubles
        b = b / 2;       // drop the last bit of b
    }
    return result;
}

// B1: square and multiply (Rosen algorithm 5), every product goes through mul_mod
uint64 mod_exp(uint64 b, uint64 n, uint64 m)
{
    if (m == 0)
    {
        throw invalid_argument("modulus is zero");
    }
    uint64 x = 1 % m; // 1 % m so that m = 1 gives 0
    uint64 power = b % m;

    while (n > 0)
    {
        if (n % 2 == 1)
        {
            x = mul_mod(x, power, m);
        }
        power = mul_mod(power, power, m);
        n = n / 2;
    }
    return x;
}

// B2: euclidean algorithm, gcd(a, 0) = a
uint64 gcd(uint64 a, uint64 b)
{
    while (b != 0)
    {
        uint64 r = a % b;
        a = b;
        b = r;
    }
    return a;
}

// B3: divide forward saving the quotients, then substitute backward
long long extended_gcd(long long a, long long b, long long &s, long long &t)
{
    vector<long long> quotients;
    long long r0 = a;
    long long r1 = b;

    // step 1.. divide forward
    while (r1 != 0)
    {
        quotients.push_back(r0 / r1);
        long long r = r0 % r1;
        r0 = r1;
        r1 = r;
    }
    long long g = r0;

    // step 2. substitute backward, start with g = 1*g + 0*0
    long long x = 1;
    long long y = 0;
    for (int i = (int)quotients.size() - 1; i >= 0; i--)
    {
        long long q = quotients[i];
        long long newY = x - q * y;
        x = y;
        y = newY;
    }
    s = x;
    t = y;
    return g;
}

// B4: inverse of a mod m in the range 0 to m - 1
uint64 mod_inverse(uint64 a, uint64 m)
{
    long long s, t;
    long long g = extended_gcd((long long)a, (long long)m, s, t);
    if (g != 1)
    {
        throw invalid_argument("no inverse");
    }

    // the cast matters, s % m with m unsigned would turn a negative s into a huge number
    // which will gve us a corrupted output
    long long r = s % (long long)m;
    if (r < 0)
    {
        r += (long long)m;
    }
    return (uint64)r;
}

// B5: trial division
bool is_prime(uint64 n)
{
    if (n < 2)
    {
        return false;
    }
    // d <= n / d is the same as d * d <= n but d * d could overflow
    for (uint64 d = 2; d <= n / d; d++)
    {
        if (n % d == 0)
        {
            return false;
        }
    }
    return true;
}

// B6
void generate_keys(uint64 p, uint64 q, uint64 e, uint64 &n, uint64 &d)
{
    if (!is_prime(p) || !is_prime(q))
    {
        throw invalid_argument("p and q must be prime");
    }
    if (p == q)
    {
        throw invalid_argument("p and q must be different");
    }

    uint64 phi = (p - 1) * (q - 1);
    if (e <= 1 || e >= phi || gcd(e, phi) != 1)
    {
        throw invalid_argument("e must be between 1 and phi and coprime to phi");
    }
    n = p * q;
    d = mod_inverse(e, phi);
}

// B7
uint64 encrypt(uint64 M, uint64 n, uint64 e)
{
    // a block that is >= n cannot be recovered
    if (M >= n)
    {
        throw invalid_argument("message block must be less than n");
    }
    return mod_exp(M, e, n);
}

uint64 decrypt(uint64 C, uint64 n, uint64 d)
{
    if (C >= n)
    {
        throw invalid_argument("ciphertext block must be less than n");
    }
    return mod_exp(C, d, n);
}

// B8: largest k such that 2525...25 (k times) is less than n
int block_size(uint64 n)
{
    uint64 z = 25;
    if (z >= n)
    {
        throw invalid_argument("n is too small");
    }

    int k = 0;
    while (z < n)
    {
        k++;
        // stop at 9 because z * 100 + 25 would overflow after this
        if (k == 9)
        {
            break;
        }
        z = z * 100 + 25;
    }
    return k;
}

string encrypt_text(const string &text, uint64 n, uint64 e)
{
    int k = block_size(n);

    // keep only the letters and make them upper case
    string clean = "";
    for (int i = 0; i < (int)text.size(); i++)
    {
        if (isalpha((unsigned char)text[i]))
        {
            clean += (char)toupper((unsigned char)text[i]);
        }
    }

    // pad with X until the length is a multiple of k
    while (clean.size() % k != 0)
    {
        clean += 'X';
    }

    int width = to_string(n).length(); // every ciphertext block gets this many digits
    string result = "";
    for (int i = 0; i < (int)clean.size(); i += k)
    {
        uint64 M = 0;
        for (int j = 0; j < k; j++)
        {
            M = M * 100 + (clean[i + j] - 'A');
        }

        string C = to_string(encrypt(M, n, e));
        while ((int)C.length() < width)
        {
            C = "0" + C;
        }

        if (i > 0)
        {
            result += " ";
        }
        result += C;
    }
    return result;
}

string decrypt_text(const string &blocks, uint64 n, uint64 d)
{
    int k = block_size(n);
    string result = "";
    uint64 num = 0;
    bool inNumber = false;

    // go one past the end so the last number gets processed too
    for (int i = 0; i <= (int)blocks.size(); i++)
    {
        if (i < (int)blocks.size() && blocks[i] >= '0' && blocks[i] <= '9')
        {
            num = num * 10 + (blocks[i] - '0');
            inNumber = true;
        }
        else if (inNumber)
        {
            // space or end of string, so the number is complete
            uint64 M = decrypt(num, n, d);

            // take.. the letters off from right to left
            string letters(k, 'A');
            for (int j = k - 1; j >= 0; j--)
            {
                uint64 value = M % 100;
                M = M / 100;
                if (value > 25)
                {
                    throw invalid_argument("bad block, the key is wrong");
                }
                letters[j] = (char)('A' + value);
            }
            result += letters;
            num = 0;
            inNumber = false;
        }
    }
    return result;
}
