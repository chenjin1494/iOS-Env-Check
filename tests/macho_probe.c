#include "NativeProbes.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *json = env_macho_audit_self_json(argv[1]);
    if (json == NULL) return 3;
    puts(json);
    free(json);
    return 0;
}
