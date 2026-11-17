#ifdef _WIN32
#define NOMINMAX
#include <windows.h>

// A valid, inert console image for the controlled launch-refusal regression.
// The parent holds the file without sharing, so the test must never run it.
int main()
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    return 0;
}
#endif
