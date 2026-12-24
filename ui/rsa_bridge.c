#include <stdlib.h>
#include "rsa.h"
#include "keys.h"
#include "file_handler.h"

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

EXPORT void bridge_srand(unsigned int seed) {
    srand(seed);
}

EXPORT int bridge_est_premier_u64(u64 n) {
    if (n < 2) return 0;
    if (n == 2 || n == 3) return 1;
    if (n % 2 == 0 || n % 3 == 0) return 0;
    for (u64 i = 5; i * i <= n; i += 6) {
        if (n % i == 0 || n % (i + 2) == 0)
            return 0;
    }
    return 1;
}
